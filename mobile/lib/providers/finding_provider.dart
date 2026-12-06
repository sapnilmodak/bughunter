import 'package:flutter/foundation.dart';
import '../models/finding.dart';
import '../services/api/api_client.dart';
import '../services/api/finding_service.dart';

class FindingProvider with ChangeNotifier {
  final FindingService findingService;

  List<Finding> _findings = [];
  bool _isLoading = false;
  String? _error;

  FindingProvider({required this.findingService});

  List<Finding> get findings => _findings;
  bool get isLoading => _isLoading;
  String? get error => _error;

  Future<void> loadFindings({
    String? scanId,
    String? severity,
    String? vulnerability,
  }) async {
    _isLoading = true;
    _error = null;
    notifyListeners();

    try {
      _findings = await findingService.getFindings(
        scanId: scanId,
        severity: severity,
        vulnerability: vulnerability,
      );
    } catch (e) {
      _error = e.toString();
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }
}

