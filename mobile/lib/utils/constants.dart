class ApiConstants {
  static const String baseUrl = String.fromEnvironment(
    'API_BASE_URL',
    defaultValue: 'http://localhost:8000',
  );
  
  static const String wsBaseUrl = String.fromEnvironment(
    'WS_BASE_URL',
    defaultValue: 'ws://localhost:8000',
  );
  
  static const String apiVersion = 'v1';
  static const String apiPrefix = '/api/$apiVersion';
}

class ApiEndpoints {
  // Auth
  static const String login = '/auth/login';
  static const String logout = '/auth/logout';
  static const String refresh = '/auth/refresh';
  static const String me = '/auth/me';
  
  // Scans
  static const String scans = '/scans';
  static String scanById(String id) => '/scans/$id';
  static String scanProgress(String id) => '/scans/$id/progress';
  static String pauseScan(String id) => '/scans/$id/pause';
  static String resumeScan(String id) => '/scans/$id/resume';
  
  // Findings
  static const String findings = '/findings/findings';
  static String findingsByScan(String scanId) => '/findings/scans/$scanId/findings';
  static String findingDetail(String scanId, int index) => '/findings/findings/$scanId/$index';
  
  // Reports
  static String reportsByScan(String scanId) => '/reports/scans/$scanId/reports';
}

