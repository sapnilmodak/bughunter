import 'dart:convert';
import 'api_client.dart';
import '../../models/scan.dart';

class ScanService {
  final ApiClient apiClient;

  ScanService({required this.apiClient});

  Future<Scan> createScan({
    required String target,
    String? depth,
    Map<String, dynamic>? config,
  }) async {
    final response = await apiClient.post(
      '/scans',
      body: {
        'target': target,
        'depth': depth ?? 'unlimited',
        'config': config,
      },
    );

    if (response.statusCode == 200 || response.statusCode == 201) {
      return Scan.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Failed to create scan: ${response.body}');
    }
  }

  Future<List<Scan>> getScans({int? limit, int? offset}) async {
    final queryParams = <String, String>{};
    if (limit != null) queryParams['limit'] = limit.toString();
    if (offset != null) queryParams['offset'] = offset.toString();

    final response = await apiClient.get('/scans', queryParams: queryParams);

    if (response.statusCode == 200) {
      final List<dynamic> data = jsonDecode(response.body);
      return data.map((json) => Scan.fromJson(json)).toList();
    } else {
      throw Exception('Failed to fetch scans: ${response.body}');
    }
  }

  Future<Scan> getScan(String scanId) async {
    final response = await apiClient.get('/scans/$scanId');

    if (response.statusCode == 200) {
      return Scan.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Failed to fetch scan: ${response.body}');
    }
  }

  Future<void> pauseScan(String scanId) async {
    final response = await apiClient.post('/scans/$scanId/pause');

    if (response.statusCode != 200) {
      throw Exception('Failed to pause scan: ${response.body}');
    }
  }

  Future<void> resumeScan(String scanId) async {
    final response = await apiClient.post('/scans/$scanId/resume');

    if (response.statusCode != 200) {
      throw Exception('Failed to resume scan: ${response.body}');
    }
  }

  Future<void> deleteScan(String scanId) async {
    final response = await apiClient.delete('/scans/$scanId');

    if (response.statusCode != 200) {
      throw Exception('Failed to delete scan: ${response.body}');
    }
  }
}

