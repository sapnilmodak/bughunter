import 'dart:async';
import 'dart:convert';
import 'package:web_socket_channel/web_socket_channel.dart';
import '../storage/secure_storage.dart';

class WebSocketService {
  static const String baseUrl = String.fromEnvironment(
    'WS_BASE_URL',
    defaultValue: 'ws://localhost:8000',
  );

  final SecureStorage storage;
  WebSocketChannel? _channel;
  StreamController<Map<String, dynamic>>? _controller;

  WebSocketService({required this.storage});

  Future<void> connect(String scanId) async {
    final token = await storage.read('access_token');
    if (token == null) {
      throw Exception('No access token available');
    }

    final uri = Uri.parse('$baseUrl/ws/scans/$scanId?token=$token');
    _channel = WebSocketChannel.connect(uri);
    _controller = StreamController<Map<String, dynamic>>.broadcast();

    _channel!.stream.listen(
      (data) {
        try {
          final json = jsonDecode(data as String);
          _controller!.add(json as Map<String, dynamic>);
        } catch (e) {
          // Ignore parse errors
        }
      },
      onError: (error) {
        _controller?.addError(error);
      },
      onDone: () {
        _controller?.close();
      },
    );
  }

  Stream<Map<String, dynamic>> get stream {
    if (_controller == null) {
      throw Exception('WebSocket not connected');
    }
    return _controller!.stream;
  }

  void disconnect() {
    _channel?.sink.close();
    _controller?.close();
    _channel = null;
    _controller = null;
  }
}

