class EnvValidator {
  static bool validateApiUrl(String? url) {
    if (url == null || url.isEmpty) {
      return false;
    }
    
    try {
      final uri = Uri.parse(url);
      return uri.hasScheme && (uri.scheme == 'http' || uri.scheme == 'https');
    } catch (e) {
      return false;
    }
  }

  static bool validateWsUrl(String? url) {
    if (url == null || url.isEmpty) {
      return false;
    }
    
    try {
      final uri = Uri.parse(url);
      return uri.hasScheme && (uri.scheme == 'ws' || uri.scheme == 'wss');
    } catch (e) {
      return false;
    }
  }

  static List<String> validateAll({
    String? apiBaseUrl,
    String? wsBaseUrl,
  }) {
    final errors = <String>[];
    
    if (!validateApiUrl(apiBaseUrl)) {
      errors.add('API_BASE_URL is not set or invalid');
    }
    
    if (!validateWsUrl(wsBaseUrl)) {
      errors.add('WS_BASE_URL is not set or invalid');
    }
    
    return errors;
  }
}

