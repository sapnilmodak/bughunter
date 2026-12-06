import 'dart:convert';
import 'package:http/http.dart' as http;
import '../api/api_client.dart';

class HealthService {
  final ApiClient apiClient;

  HealthService({required this.apiClient});

  Future<bool> checkHealth() async {
    try {
      final response = await apiClient.get(
        '/status/health',
        includeAuth: false,
      );
      return response.statusCode == 200;
    } catch (e) {
      return false;
    }
  }

  Future<Map<String, dynamic>?> getSystemStatus() async {
    try {
      final response = await apiClient.get('/status/status');
      if (response.statusCode == 200) {
        return jsonDecode(response.body) as Map<String, dynamic>;
      }
    } catch (e) {
      // Ignore errors
    }
    return null;
  }
}

