import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import 'app.dart';
import 'services/storage/secure_storage.dart';
import 'services/api/api_client.dart';
import 'services/api/auth_service.dart';
import 'providers/auth_provider.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const AnaveshakApp());
}

class AnaveshakApp extends StatelessWidget {
  const AnaveshakApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MultiProvider(
      providers: [
        Provider<SecureStorage>(
          create: (_) => SecureStorage(),
        ),
        Provider<ApiClient>(
          create: (context) => ApiClient(),
        ),
        Provider<AuthService>(
          create: (context) => AuthService(
            apiClient: context.read<ApiClient>(),
            storage: context.read<SecureStorage>(),
          ),
        ),
        ChangeNotifierProvider<AuthProvider>(
          create: (context) => AuthProvider(
            authService: context.read<AuthService>(),
          )..checkAuth(),
        ),
      ],
      child: MaterialApp(
        title: 'ANAVESHAK',
        theme: ThemeData(
          colorScheme: ColorScheme.fromSeed(
            seedColor: const Color(0xFFFF9933), // Saffron
            brightness: Brightness.light,
          ),
          useMaterial3: true,
        ),
        home: const App(),
        debugShowCheckedModeBanner: false,
      ),
    );
  }
}

