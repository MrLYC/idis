import type { AdminState } from '../types';

export interface CliBuilderOptions {
  includeToken?: boolean;
  showAll?: boolean;
  multiline?: boolean;
}

export function buildCliCommand(d: AdminState, opts?: CliBuilderOptions): string;
