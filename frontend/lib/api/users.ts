import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface User {
  user_id: string;
  username: string;
  role: string;
  active: boolean;
  metadata?: Record<string, any>;
  created_at?: number;
  updated_at?: number;
}

export interface UserCreate {
  user_id: string;
  username: string;
  role?: string;
  active?: boolean;
  metadata?: Record<string, any>;
}

export interface UserUpdate {
  username?: string;
  role?: string;
  active?: boolean;
  metadata?: Record<string, any>;
}

export const usersApi = {
  /**
   * List users
   */
  async list(): Promise<User[]> {
    return apiClient.get<User[]>('/users').then((res) => asArray<User>(res));
  },

  /**
   * Get user by ID
   */
  async get(userId: string): Promise<User> {
    return apiClient.get<User>(`/users/${userId}`);
  },

  /**
   * Create user
   */
  async create(data: UserCreate): Promise<User> {
    return apiClient.post<User>('/users', data);
  },

  /**
   * Update user
   */
  async update(userId: string, data: UserUpdate): Promise<User> {
    return apiClient.put<User>(`/users/${userId}`, data);
  },

  /**
   * Delete user
   */
  async delete(userId: string): Promise<void> {
    return apiClient.delete(`/users/${userId}`);
  },
};

