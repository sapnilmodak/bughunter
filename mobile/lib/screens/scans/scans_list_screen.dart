import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../../services/api/api_client.dart';
import '../../services/api/scan_service.dart';
import '../../models/scan.dart';
import 'scan_detail_screen.dart';
import 'create_scan_screen.dart';

class ScansListScreen extends StatefulWidget {
  const ScansListScreen({super.key});

  @override
  State<ScansListScreen> createState() => _ScansListScreenState();
}

class _ScansListScreenState extends State<ScansListScreen> {
  final ScanService _scanService = ScanService(
    apiClient: ApiClient(),
  );
  List<Scan> _scans = [];
  bool _isLoading = true;

  @override
  void initState() {
    super.initState();
    _loadScans();
  }

  Future<void> _loadScans() async {
    setState(() {
      _isLoading = true;
    });

    try {
      final scans = await _scanService.getScans();
      setState(() {
        _scans = scans;
      });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to load scans: $e')),
        );
      }
    } finally {
      setState(() {
        _isLoading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: _isLoading
          ? const Center(child: CircularProgressIndicator())
          : _scans.isEmpty
              ? Center(
                  child: Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      const Icon(Icons.scanner, size: 64, color: Colors.grey),
                      const SizedBox(height: 16),
                      const Text('No scans yet'),
                      const SizedBox(height: 8),
                      ElevatedButton(
                        onPressed: () {
                          Navigator.push(
                            context,
                            MaterialPageRoute(
                              builder: (_) => const CreateScanScreen(),
                            ),
                          ).then((_) => _loadScans());
                        },
                        child: const Text('Create Scan'),
                      ),
                    ],
                  ),
                )
              : RefreshIndicator(
                  onRefresh: _loadScans,
                  child: ListView.builder(
                    itemCount: _scans.length,
                    itemBuilder: (context, index) {
                      final scan = _scans[index];
                      return ListTile(
                        title: Text(scan.target),
                        subtitle: Text('Status: ${scan.state}'),
                        trailing: Text('${scan.stats['findings_count'] ?? 0} findings'),
                        onTap: () {
                          Navigator.push(
                            context,
                            MaterialPageRoute(
                              builder: (_) => ScanDetailScreen(scan: scan),
                            ),
                          ).then((_) => _loadScans());
                        },
                      );
                    },
                  ),
                ),
      floatingActionButton: FloatingActionButton(
        onPressed: () {
          Navigator.push(
            context,
            MaterialPageRoute(
              builder: (_) => const CreateScanScreen(),
            ),
          ).then((_) => _loadScans());
        },
        child: const Icon(Icons.add),
      ),
    );
  }
}

