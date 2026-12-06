import { apiClient } from './client';

export interface CatalogEntry {
  file: string;
  sha256: string | null;
  size: number | null;
  is_plugin: boolean;
  installable: boolean;
  allowlist: 'allowed' | 'not_listed' | 'not_enforced';
  name: string | null;
  version: string | null;
  description: string;
  author: string;
  category: string;
  dependencies: string[];
  available_versions: string[];
  loaded_version: string | null;
  errors: string[];
  warnings: string[];
}

export interface Catalog {
  entries: CatalogEntry[];
  directory_exists: boolean;
  truncated: boolean;
  allowlist_enforced: boolean;
}

export interface DependencyResolution {
  file: string;
  resolvable: boolean;
  /** Dependencies first, the requested plugin last. */
  order: { name: string; version: string; file: string }[];
  missing: { required_by: string; requirement: string; available_versions: string }[];
  conflicts: { required_by: string; requirement: string; selected_version: string }[];
  cycles: string[][];
}

export const extensionCatalogApi = {
  async list(): Promise<Catalog> {
    return apiClient.get<Catalog>('/extension-catalog');
  },

  async resolve(file: string): Promise<DependencyResolution> {
    return apiClient.get<DependencyResolution>(`/extension-catalog/resolve?file=${encodeURIComponent(file)}`);
  },
};
