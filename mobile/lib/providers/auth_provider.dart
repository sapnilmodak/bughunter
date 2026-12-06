import 'package:flutter/foundation.dart';
import '../models/user.dart';
import '../services/api/auth_service.dart';

class AuthProvider with ChangeNotifier {
  final AuthService authService;

  User? _user;
  bool _isAuthenticated = false;
  bool _isLoading = true;

  AuthProvider({required this.authService});

  User? get user => _user;
  bool get isAuthenticated => _isAuthenticated;
  bool get isLoading => _isLoading;

  Future<void> checkAuth() async {
    _isLoading = true;
    notifyListeners();

    try {
      final user = await authService.getCurrentUser();
      if (user != null) {
        _user = user;
        _isAuthenticated = true;
      } else {
        _user = null;
        _isAuthenticated = false;
      }
    } catch (e) {
      _user = null;
      _isAuthenticated = false;
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  Future<Map<String, dynamic>> login(String username, String password) async {
    _isLoading = true;
    notifyListeners();

    try {
      final result = await authService.login(username, password);
      if (result['success'] == true) {
        _user = result['user'] as User;
        _isAuthenticated = true;
        return {'success': true};
      } else {
        return result;
      }
    } catch (e) {
      return {'success': false, 'error': e.toString()};
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  Future<void> logout() async {
    await authService.logout();
    _user = null;
    _isAuthenticated = false;
    notifyListeners();
  }
}

