import 'package:flutter/material.dart';
import '../../services/api/api_client.dart';
import '../../services/api/finding_service.dart';
import '../../models/finding.dart';
import 'finding_detail_screen.dart';

class FindingsListScreen extends StatefulWidget {
  const FindingsListScreen({super.key});

  @override
  State<FindingsListScreen> createState() => _FindingsListScreenState();
}

class _FindingsListScreenState extends State<FindingsListScreen> {
  final FindingService _findingService = FindingService(
    apiClient: ApiClient(),
  );
  List<Finding> _findings = [];
  bool _isLoading = true;

  @override
  void initState() {
    super.initState();
    _loadFindings();
  }

  Future<void> _loadFindings() async {
    setState(() {
      _isLoading = true;
    });

    try {
      final findings = await _findingService.getFindings();
      setState(() {
        _findings = findings;
      });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to load findings: $e')),
        );
      }
    } finally {
      setState(() {
        _isLoading = false;
      });
    }
  }

  Color _getSeverityColor(String severity) {
    switch (severity.toLowerCase()) {
      case 'critical':
        return Colors.red;
      case 'high':
        return Colors.orange;
      case 'medium':
        return Colors.yellow;
      default:
        return Colors.grey;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: _isLoading
          ? const Center(child: CircularProgressIndicator())
          : _findings.isEmpty
              ? const Center(child: Text('No findings yet'))
              : RefreshIndicator(
                  onRefresh: _loadFindings,
                  child: ListView.builder(
                    itemCount: _findings.length,
                    itemBuilder: (context, index) {
                      final finding = _findings[index];
                      return ListTile(
                        leading: CircleAvatar(
                          backgroundColor: _getSeverityColor(finding.severity),
                          child: Text(
                            finding.severity[0].toUpperCase(),
                            style: const TextStyle(color: Colors.white),
                          ),
                        ),
                        title: Text(finding.vulnerability),
                        subtitle: Text(finding.endpoint),
                        trailing: Text('${(finding.confidence * 100).toInt()}%'),
                        onTap: () {
                          Navigator.push(
                            context,
                            MaterialPageRoute(
                              builder: (_) => FindingDetailScreen(finding: finding),
                            ),
                          );
                        },
                      );
                    },
                  ),
                ),
    );
  }
}

