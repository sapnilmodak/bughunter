import 'dart:convert';
import 'api_client.dart';
import '../storage/secure_storage.dart';
import '../../models/user.dart';

class AuthService {
  final ApiClient apiClient;
  final SecureStorage storage;

  AuthService({
    required this.apiClient,
    required this.storage,
  });

  Future<Map<String, dynamic>> login(String username, String password) async {
    final response = await apiClient.post(
      '/auth/login',
      body: {
        'username': username,
        'password': password,
      },
      includeAuth: false,
    );

    if (response.statusCode == 200) {
      final data = jsonDecode(response.body);
      
      // Store tokens
      await storage.write('access_token', data['access_token']);
      await storage.write('refresh_token', data['refresh_token']);
      
      return {
        'success': true,
        'user': User.fromJson(data['user']),
      };
    } else {
      return {
        'success': false,
        'error': jsonDecode(response.body)['detail'] ?? 'Login failed',
      };
    }
  }

  Future<void> logout() async {
    try {
      await apiClient.post('/auth/logout');
    } catch (e) {
      // Ignore errors
    } finally {
      await storage.deleteAll();
    }
  }

  Future<User?> getCurrentUser() async {
    try {
      final response = await apiClient.get('/auth/me');
      if (response.statusCode == 200) {
        return User.fromJson(jsonDecode(response.body));
      }
    } catch (e) {
      // Ignore errors
    }
    return null;
  }
}

