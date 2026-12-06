class Scan {
  final String jobId;
  final String target;
  final String state;
  final int createdAt;
  final int updatedAt;
  final Map<String, dynamic> progress;
  final Map<String, dynamic> stats;

  Scan({
    required this.jobId,
    required this.target,
    required this.state,
    required this.createdAt,
    required this.updatedAt,
    required this.progress,
    required this.stats,
  });

  factory Scan.fromJson(Map<String, dynamic> json) {
    return Scan(
      jobId: json['job_id'] as String,
      target: json['target'] as String,
      state: json['state'] as String,
      createdAt: json['created_at'] as int,
      updatedAt: json['updated_at'] as int,
      progress: json['progress'] as Map<String, dynamic>? ?? {},
      stats: json['stats'] as Map<String, dynamic>? ?? {},
    );
  }

  Map<String, dynamic> toJson() {
    return {
      'job_id': jobId,
      'target': target,
      'state': state,
      'created_at': createdAt,
      'updated_at': updatedAt,
      'progress': progress,
      'stats': stats,
    };
  }
}

