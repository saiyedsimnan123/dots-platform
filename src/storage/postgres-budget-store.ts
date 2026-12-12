/**
 * Next-Generation Dots AI Platform - PostgreSQL Token & Cost Budget Store
 * Phase 5E.4: Advisory-Locked Atomic Usage Enforcement & Cross-Host Persistence
 */

import { randomUUID } from 'node:crypto';
import type { ModelUsage } from '../model/types.ts';
import type { TaskUsageSummary } from '../model/budget-tracker.ts';
import { BudgetExceededError } from '../model/budget-tracker.ts';
import type { PostgresDatabaseManager } from './postgres-database.ts';
import type { PostgresQueryClient } from './postgres-lease-adapter.ts';
import { DatabaseError, ValidationError } from '../domain/errors.ts';

interface PgUsageAggRow {
  prompt_tokens: string | number | null;
  completion_tokens: string | number | null;
  total_cost: string | number | null;
}

export class PostgresBudgetStore {
  private readonly pg: PostgresDatabaseManager;
  private readonly maxCostPerTaskUsd: number;
  private readonly maxTokensPerTask: number;

  constructor(
    pg: PostgresDatabaseManager,
    options: { readonly maxCostPerTaskUsd: number; readonly maxTokensPerTask: number }
  ) {
    this.pg = pg;
    this.maxCostPerTaskUsd = options.maxCostPerTaskUsd;
    this.maxTokensPerTask = options.maxTokensPerTask;
  }

  private async queryTaskSummary(
    client: PostgresQueryClient,
    taskId: string
  ): Promise<TaskUsageSummary> {
    const res = await client.query<PgUsageAggRow>(
      `SELECT
         COALESCE(SUM(prompt_tokens), 0)::bigint AS prompt_tokens,
         COALESCE(SUM(completion_tokens), 0)::bigint AS completion_tokens,
         COALESCE(SUM(estimated_cost_usd), 0.0)::double precision AS total_cost
       FROM token_usages
       WHERE task_id = $1`,
      [taskId]
    );
    const row = res.rows[0];
    const promptTokens = Number(row?.prompt_tokens ?? 0);
    const completionTokens = Number(row?.completion_tokens ?? 0);
    const totalCostUsd = Number(row?.total_cost ?? 0.0);
    return {
      promptTokens,
      completionTokens,
      totalTokens: promptTokens + completionTokens,
      totalCostUsd
    };
  }

  public async recordUsage(
    taskId: string,
    provider: string,
    model: string,
    usage: ModelUsage
  ): Promise<TaskUsageSummary> {
    if (!taskId || typeof taskId !== 'string' || taskId.trim() === '') {
      throw new ValidationError('taskId must be a non-empty string.');
    }

    return this.pg.withTransaction(async (tx) => {
      // Serialize concurrent usage accounting per task across all hosts
      await tx.query("SELECT pg_advisory_xact_lock(hashtext('dots_pg_budget'), hashtext($1))", [taskId]);

      const existing = await this.queryTaskSummary(tx, taskId);
      const newPrompt = existing.promptTokens + usage.promptTokens;
      const newCompletion = existing.completionTokens + usage.completionTokens;
      const newTotalTokens = existing.totalTokens + usage.totalTokens;
      const newTotalCost = existing.totalCostUsd + usage.estimatedCostUsd;

      if (newTotalTokens > this.maxTokensPerTask) {
        throw new BudgetExceededError(
          taskId,
          newTotalCost,
          this.maxCostPerTaskUsd,
          `Token limit breached (${newTotalTokens} > ${this.maxTokensPerTask} tokens)`
        );
      }

      if (newTotalCost > this.maxCostPerTaskUsd) {
        throw new BudgetExceededError(
          taskId,
          newTotalCost,
          this.maxCostPerTaskUsd,
          `Financial cost ceiling breached ($${newTotalCost.toFixed(4)} > $${this.maxCostPerTaskUsd.toFixed(4)})`
        );
      }

      const id = randomUUID();
      const now = new Date().toISOString();
      try {
        await tx.query(
          `INSERT INTO token_usages (
            id, task_id, provider, model, prompt_tokens, completion_tokens,
            estimated_cost_usd, timestamp
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz)`,
          [
            id,
            taskId,
            provider,
            model,
            usage.promptTokens,
            usage.completionTokens,
            usage.estimatedCostUsd,
            now
          ]
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/foreign key|23503/i.test(msg)) {
          throw new DatabaseError(`Token usage task_id '${taskId}' does not exist.`, { taskId });
        }
        throw err;
      }

      return {
        promptTokens: newPrompt,
        completionTokens: newCompletion,
        totalTokens: newTotalTokens,
        totalCostUsd: newTotalCost
      };
    });
  }

  public async getUsageForTask(taskId: string): Promise<TaskUsageSummary> {
    if (!taskId || typeof taskId !== 'string' || taskId.trim() === '') {
      throw new ValidationError('taskId must be a non-empty string.');
    }
    return this.queryTaskSummary(this.pg, taskId);
  }
}
