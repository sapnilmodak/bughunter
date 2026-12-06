import 'package:flutter/material.dart';
import '../../models/finding.dart';

class FindingDetailScreen extends StatelessWidget {
  final Finding finding;

  const FindingDetailScreen({super.key, required this.finding});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(finding.vulnerability),
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Severity: ${finding.severity}',
                    style: Theme.of(context).textTheme.titleLarge,
                  ),
                  const SizedBox(height: 8),
                  Text('Confidence: ${(finding.confidence * 100).toInt()}%'),
                  const SizedBox(height: 8),
                  Text('Method: ${finding.method}'),
                  const SizedBox(height: 8),
                  Text('Endpoint: ${finding.endpoint}'),
                  if (finding.parameter != null) ...[
                    const SizedBox(height: 8),
                    Text('Parameter: ${finding.parameter}'),
                  ],
                ],
              ),
            ),
          ),
          if (finding.payload != null) ...[
            const SizedBox(height: 16),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Payload',
                      style: Theme.of(context).textTheme.titleMedium,
                    ),
                    const SizedBox(height: 8),
                    SelectableText(
                      finding.payload!,
                      style: const TextStyle(fontFamily: 'monospace'),
                    ),
                  ],
                ),
              ),
            ),
          ],
          if (finding.evidence != null) ...[
            const SizedBox(height: 16),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Evidence',
                      style: Theme.of(context).textTheme.titleMedium,
                    ),
                    const SizedBox(height: 8),
                    Text(finding.evidence.toString()),
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

