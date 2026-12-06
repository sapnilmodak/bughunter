import 'package:intl/intl.dart';

class Formatters {
  static String formatDate(int timestamp, {String format = 'MMM d, yyyy HH:mm'}) {
    final date = DateTime.fromMillisecondsSinceEpoch(timestamp * 1000);
    return DateFormat(format).format(date);
  }
  
  static String formatRelativeTime(int timestamp) {
    final date = DateTime.fromMillisecondsSinceEpoch(timestamp * 1000);
    final now = DateTime.now();
    final difference = now.difference(date);
    
    if (difference.inDays > 0) {
      return '${difference.inDays} day${difference.inDays > 1 ? 's' : ''} ago';
    } else if (difference.inHours > 0) {
      return '${difference.inHours} hour${difference.inHours > 1 ? 's' : ''} ago';
    } else if (difference.inMinutes > 0) {
      return '${difference.inMinutes} minute${difference.inMinutes > 1 ? 's' : ''} ago';
    } else {
      return 'Just now';
    }
  }
  
  static String formatPercentage(double value) {
    return '${(value * 100).toInt()}%';
  }
  
  static String formatConfidence(double confidence) {
    return '${(confidence * 100).toInt()}%';
  }
}

