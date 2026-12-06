import 'dart:convert';
import 'api_client.dart';
import '../../models/finding.dart';

class FindingService {
  final ApiClient apiClient;

  FindingService({required this.apiClient});

  Future<List<Finding>> getFindings({
    String? scanId,
    int? limit,
    int? offset,
    String? severity,
    String? vulnerability,
  }) async {
    final queryParams = <String, String>{};
    if (limit != null) queryParams['limit'] = limit.toString();
    if (offset != null) queryParams['offset'] = offset.toString();
    if (severity != null) queryParams['severity'] = severity;
    if (vulnerability != null) queryParams['vulnerability'] = vulnerability;

    final endpoint = scanId != null
        ? '/findings/scans/$scanId/findings'
        : '/findings/findings';

    final response = await apiClient.get(endpoint, queryParams: queryParams);

    if (response.statusCode == 200) {
      final List<dynamic> data = jsonDecode(response.body);
      return data.map((json) => Finding.fromJson(json)).toList();
    } else {
      throw Exception('Failed to fetch findings: ${response.body}');
    }
  }

  Future<Finding> getFinding(String scanId, int findingIndex) async {
    final response = await apiClient.get('/findings/findings/$scanId/$findingIndex');

    if (response.statusCode == 200) {
      return Finding.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Failed to fetch finding: ${response.body}');
    }
  }
}

