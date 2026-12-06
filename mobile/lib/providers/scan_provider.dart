import 'package:flutter/foundation.dart';
import '../models/scan.dart';
import '../services/api/api_client.dart';
import '../services/api/scan_service.dart';

class ScanProvider with ChangeNotifier {
  final ScanService scanService;

  List<Scan> _scans = [];
  bool _isLoading = false;
  String? _error;

  ScanProvider({required this.scanService});

  List<Scan> get scans => _scans;
  bool get isLoading => _isLoading;
  String? get error => _error;

  Future<void> loadScans() async {
    _isLoading = true;
    _error = null;
    notifyListeners();

    try {
      _scans = await scanService.getScans();
    } catch (e) {
      _error = e.toString();
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  Future<Scan?> createScan({
    required String target,
    String? depth,
  }) async {
    try {
      final scan = await scanService.createScan(target: target, depth: depth);
      _scans.insert(0, scan);
      notifyListeners();
      return scan;
    } catch (e) {
      _error = e.toString();
      notifyListeners();
      return null;
    }
  }

  Future<bool> pauseScan(String scanId) async {
    try {
      await scanService.pauseScan(scanId);
      await loadScans();
      return true;
    } catch (e) {
      _error = e.toString();
      notifyListeners();
      return false;
    }
  }

  Future<bool> resumeScan(String scanId) async {
    try {
      await scanService.resumeScan(scanId);
      await loadScans();
      return true;
    } catch (e) {
      _error = e.toString();
      notifyListeners();
      return false;
    }
  }

  Future<bool> deleteScan(String scanId) async {
    try {
      await scanService.deleteScan(scanId);
      _scans.removeWhere((s) => s.jobId == scanId);
      notifyListeners();
      return true;
    } catch (e) {
      _error = e.toString();
      notifyListeners();
      return false;
    }
  }
}

