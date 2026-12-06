import 'package:flutter/material.dart';
import '../../services/api/api_client.dart';
import '../../services/api/scan_service.dart';
import '../../widgets/toast.dart';

class CreateScanScreen extends StatefulWidget {
  const CreateScanScreen({super.key});

  @override
  State<CreateScanScreen> createState() => _CreateScanScreenState();
}

class _CreateScanScreenState extends State<CreateScanScreen> {
  final _formKey = GlobalKey<FormState>();
  final _targetController = TextEditingController();
  final _usernameController = TextEditingController();
  final _passwordController = TextEditingController();
  final _scanService = ScanService(apiClient: ApiClient());
  bool _isLoading = false;
  bool _authenticatedScan = false;
  String _profile = 'owasp-full';

  @override
  void dispose() {
    _targetController.dispose();
    _usernameController.dispose();
    _passwordController.dispose();
    super.dispose();
  }

  Future<void> _createScan() async {
    if (!_formKey.currentState!.validate()) return;

    setState(() {
      _isLoading = true;
    });

    try {
      final config = <String, dynamic>{
        'profile': _profile,
        'deep_scan': true,
        'max_scan_duration_seconds': null,
        'exploitdb_enrichment': true,
        'scanner_modules': {
          'auto_run': true,
          'max_templates': 250,
          'max_endpoints_tested': 40,
        },
        if (_authenticatedScan) 'test_rate_limits': true,
        'discovery': {
          'pre_scan_recon': true,
          'deep_unauthenticated': true,
          'hidden_api_discovery': true,
          'directory_bruteforce': true,
          if (_authenticatedScan) 'browser_crawl_enabled': true,
        },
        'attack': {
          'profile': _profile,
          'max_endpoints': null,
          'max_parameters': null,
          'max_yaml_tests': null,
          'intelligent_prioritization': true,
          'deep_unauthenticated': true,
          'aggressive_yaml_matching': true,
          'run_unmatched_yaml_tests': true,
        },
        if (_authenticatedScan)
          'auth': {
            'mode': 'auto',
            'require_success': true,
            'username': _usernameController.text.trim(),
            'password': _passwordController.text,
          },
        'exploitation': {
          'verify_generated_pocs': true,
          'verification_timeout_seconds': 20,
        },
      };

      await _scanService.createScan(
        target: _targetController.text.trim(),
        depth: 'unlimited',
        config: config,
      );
      if (mounted) {
        Toast.success(context, 'Scan created successfully!');
        Navigator.pop(context);
      }
    } catch (e) {
      if (mounted) {
        Toast.error(context, 'Failed to create scan: $e');
      }
    } finally {
      if (mounted) {
        setState(() {
          _isLoading = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Create Scan'),
      ),
      body: Form(
        key: _formKey,
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            TextFormField(
              controller: _targetController,
              decoration: const InputDecoration(
                labelText: 'Target URL or Domain',
                border: OutlineInputBorder(),
                hintText: 'https://example.com',
              ),
              validator: (value) {
                if (value == null || value.isEmpty) {
                  return 'Please enter a target';
                }
                return null;
              },
            ),
            const SizedBox(height: 16),
            DropdownButtonFormField<String>(
              initialValue: _profile,
              decoration: const InputDecoration(
                labelText: 'Scan Profile',
                border: OutlineInputBorder(),
              ),
              items: const [
                DropdownMenuItem(value: 'deep', child: Text('Deep Unlimited')),
                DropdownMenuItem(value: 'owasp-full', child: Text('OWASP Full Unlimited')),
              ],
              onChanged: _isLoading
                  ? null
                  : (value) {
                      if (value == null) return;
                      setState(() {
                        _profile = value;
                      });
                    },
            ),
            const SizedBox(height: 16),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Authenticated Login'),
              subtitle: const Text('Login first, then crawl and test the authenticated session.'),
              value: _authenticatedScan,
              onChanged: _isLoading
                  ? null
                  : (value) {
                      setState(() {
                        _authenticatedScan = value;
                      });
                    },
            ),
            if (_authenticatedScan) ...[
              const SizedBox(height: 12),
              TextFormField(
                controller: _usernameController,
                decoration: const InputDecoration(
                  labelText: 'Username / Email',
                  border: OutlineInputBorder(),
                ),
                validator: (value) {
                  if (!_authenticatedScan) return null;
                  if (value == null || value.trim().isEmpty) {
                    return 'Please enter a username';
                  }
                  return null;
                },
              ),
              const SizedBox(height: 12),
              TextFormField(
                controller: _passwordController,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: 'Password',
                  border: OutlineInputBorder(),
                ),
                validator: (value) {
                  if (!_authenticatedScan) return null;
                  if (value == null || value.isEmpty) {
                    return 'Please enter a password';
                  }
                  return null;
                },
              ),
            ],
            const SizedBox(height: 24),
            ElevatedButton(
              onPressed: _isLoading ? null : _createScan,
              style: ElevatedButton.styleFrom(
                padding: const EdgeInsets.symmetric(vertical: 16),
              ),
              child: _isLoading
                  ? const SizedBox(
                      height: 20,
                      width: 20,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Text('Create Scan'),
            ),
          ],
        ),
      ),
    );
  }
}

