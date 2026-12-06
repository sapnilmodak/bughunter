class Finding {
  final String? findingId;
  final String vulnerability;
  final String endpoint;
  final String? parameter;
  final String? payload;
  final double confidence;
  final String severity;
  final String method;
  final Map<String, dynamic>? metrics;
  final Map<String, dynamic>? evidence;
  final int? timestamp;

  Finding({
    this.findingId,
    required this.vulnerability,
    required this.endpoint,
    this.parameter,
    this.payload,
    required this.confidence,
    required this.severity,
    required this.method,
    this.metrics,
    this.evidence,
    this.timestamp,
  });

  factory Finding.fromJson(Map<String, dynamic> json) {
    return Finding(
      findingId: json['finding_id'] as String?,
      vulnerability: json['vulnerability'] as String,
      endpoint: json['endpoint'] as String,
      parameter: json['parameter'] as String?,
      payload: json['payload'] as String?,
      confidence: (json['confidence'] as num).toDouble(),
      severity: json['severity'] as String,
      method: json['method'] as String,
      metrics: json['metrics'] as Map<String, dynamic>?,
      evidence: json['evidence'] as Map<String, dynamic>?,
      timestamp: json['timestamp'] as int?,
    );
  }

  Map<String, dynamic> toJson() {
    return {
      'finding_id': findingId,
      'vulnerability': vulnerability,
      'endpoint': endpoint,
      'parameter': parameter,
      'payload': payload,
      'confidence': confidence,
      'severity': severity,
      'method': method,
      'metrics': metrics,
      'evidence': evidence,
      'timestamp': timestamp,
    };
  }
}

