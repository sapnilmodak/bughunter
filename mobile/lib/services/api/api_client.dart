import 'dart:convert';
import 'package:http/http.dart' as http;
import '../storage/secure_storage.dart';

class ApiClient {
  static const String baseUrl = String.fromEnvironment(
    'API_BASE_URL',
    defaultValue: 'http://localhost:8000',
  );

  final SecureStorage? storage;

  ApiClient({this.storage});

  Future<Map<String, String>> _getHeaders({bool includeAuth = true}) async {
    final headers = <String, String>{
      'Content-Type': 'application/json',
    };

    if (includeAuth && storage != null) {
      final token = await storage!.read('access_token');
      if (token != null) {
        headers['Authorization'] = 'Bearer $token';
      }
    }

    return headers;
  }

  Future<http.Response> get(
    String endpoint, {
    Map<String, String>? queryParams,
    bool includeAuth = true,
  }) async {
    final uri = Uri.parse('$baseUrl/api/v1$endpoint').replace(
      queryParameters: queryParams,
    );

    final response = await http.get(
      uri,
      headers: await _getHeaders(includeAuth: includeAuth),
    );

    if (response.statusCode == 401 && includeAuth) {
      // Try to refresh token
      final refreshed = await _refreshToken();
      if (refreshed) {
        // Retry request
        return await http.get(
          uri,
          headers: await _getHeaders(includeAuth: includeAuth),
        );
      }
    }

    return response;
  }

  Future<http.Response> post(
    String endpoint, {
    Map<String, dynamic>? body,
    bool includeAuth = true,
  }) async {
    final uri = Uri.parse('$baseUrl/api/v1$endpoint');

    final response = await http.post(
      uri,
      headers: await _getHeaders(includeAuth: includeAuth),
      body: body != null ? jsonEncode(body) : null,
    );

    if (response.statusCode == 401 && includeAuth) {
      final refreshed = await _refreshToken();
      if (refreshed) {
        return await http.post(
          uri,
          headers: await _getHeaders(includeAuth: includeAuth),
          body: body != null ? jsonEncode(body) : null,
        );
      }
    }

    return response;
  }

  Future<http.Response> put(
    String endpoint, {
    Map<String, dynamic>? body,
    bool includeAuth = true,
  }) async {
    final uri = Uri.parse('$baseUrl/api/v1$endpoint');

    final response = await http.put(
      uri,
      headers: await _getHeaders(includeAuth: includeAuth),
      body: body != null ? jsonEncode(body) : null,
    );

    if (response.statusCode == 401 && includeAuth) {
      final refreshed = await _refreshToken();
      if (refreshed) {
        return await http.put(
          uri,
          headers: await _getHeaders(includeAuth: includeAuth),
          body: body != null ? jsonEncode(body) : null,
        );
      }
    }

    return response;
  }

  Future<http.Response> delete(
    String endpoint, {
    bool includeAuth = true,
  }) async {
    final uri = Uri.parse('$baseUrl/api/v1$endpoint');

    final response = await http.delete(
      uri,
      headers: await _getHeaders(includeAuth: includeAuth),
    );

    if (response.statusCode == 401 && includeAuth) {
      final refreshed = await _refreshToken();
      if (refreshed) {
        return await http.delete(
          uri,
          headers: await _getHeaders(includeAuth: includeAuth),
        );
      }
    }

    return response;
  }

  Future<bool> _refreshToken() async {
    if (storage == null) return false;

    try {
      final refreshToken = await storage!.read('refresh_token');
      if (refreshToken == null) return false;

      final response = await post(
        '/auth/refresh',
        body: {'refresh_token': refreshToken},
        includeAuth: false,
      );

      if (response.statusCode == 200) {
        final data = jsonDecode(response.body);
        await storage!.write('access_token', data['access_token']);
        return true;
      }
    } catch (e) {
      // Ignore errors
    }

    return false;
  }
}

