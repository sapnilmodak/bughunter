import 'package:flutter/material.dart';
import '../../models/scan.dart';
import '../../services/api/api_client.dart';
import '../../services/api/scan_service.dart';

class ScanDetailScreen extends StatefulWidget {
  final Scan scan;

  const ScanDetailScreen({super.key, required this.scan});

  @override
  State<ScanDetailScreen> createState() => _ScanDetailScreenState();
}

class _ScanDetailScreenState extends State<ScanDetailScreen> {
  late Scan _scan;
  final _scanService = ScanService(apiClient: ApiClient());
  bool _isLoading = false;

  @override
  void initState() {
    super.initState();
    _scan = widget.scan;
    _loadScan();
  }

  Future<void> _loadScan() async {
    setState(() {
      _isLoading = true;
    });

    try {
      final scan = await _scanService.getScan(_scan.jobId);
      setState(() {
        _scan = scan;
      });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to load scan: $e')),
        );
      }
    } finally {
      setState(() {
        _isLoading = false;
      });
    }
  }

  Future<void> _pauseScan() async {
    try {
      await _scanService.pauseScan(_scan.jobId);
      _loadScan();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to pause scan: $e')),
        );
      }
    }
  }

  Future<void> _resumeScan() async {
    try {
      await _scanService.resumeScan(_scan.jobId);
      _loadScan();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to resume scan: $e')),
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(_scan.target),
      ),
      body: _isLoading
          ? const Center(child: CircularProgressIndicator())
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Status: ${_scan.state}',
                          style: Theme.of(context).textTheme.titleLarge,
                        ),
                        const SizedBox(height: 16),
                        LinearProgressIndicator(
                          value: (_scan.progress['percentage'] ?? 0) / 100,
                        ),
                        const SizedBox(height: 8),
                        Text('${_scan.progress['percentage'] ?? 0}% complete'),
                        const SizedBox(height: 16),
                        Text('Findings: ${_scan.stats['findings_count'] ?? 0}'),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 16),
                if (_scan.state == 'running')
                  ElevatedButton(
                    onPressed: _pauseScan,
                    child: const Text('Pause Scan'),
                  ),
                if (_scan.state == 'paused')
                  ElevatedButton(
                    onPressed: _resumeScan,
                    child: const Text('Resume Scan'),
                  ),
              ],
            ),
    );
  }
}

