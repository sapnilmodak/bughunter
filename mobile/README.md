# ANAVESHAK Mobile App

Flutter mobile application for ANAVESHAK Security Testing Framework.

## Getting Started

### Prerequisites

- Flutter SDK 3.0 or higher
- Android Studio / Xcode (for mobile development)
- Backend API running and accessible

### Installation

1. Install Flutter dependencies:
```bash
flutter pub get
```

2. Configure API URL (optional, defaults to localhost):
```bash
# For development, edit lib/services/api/api_client.dart
# Or use --dart-define during build
```

### Running the App

#### Development

```bash
# Run on connected device/emulator
flutter run

# Run with custom API URL
flutter run --dart-define=API_BASE_URL=http://your-api.com
```

#### Android

```bash
# Build APK
flutter build apk --release \
  --dart-define=API_BASE_URL=https://your-api.com \
  --dart-define=WS_BASE_URL=wss://your-api.com

# Build App Bundle (for Play Store)
flutter build appbundle --release \
  --dart-define=API_BASE_URL=https://your-api.com \
  --dart-define=WS_BASE_URL=wss://your-api.com
```

#### iOS

```bash
# Build for iOS
flutter build ios --release \
  --dart-define=API_BASE_URL=https://your-api.com \
  --dart-define=WS_BASE_URL=wss://your-api.com
```

## Project Structure

```
lib/
├── main.dart              # App entry point
├── app.dart                # Root app widget
├── models/                 # Data models
│   ├── scan.dart
│   ├── finding.dart
│   └── user.dart
├── services/               # API and storage services
│   ├── api/
│   │   ├── api_client.dart
│   │   ├── auth_service.dart
│   │   ├── scan_service.dart
│   │   └── finding_service.dart
│   ├── storage/
│   │   └── secure_storage.dart
│   └── websocket/
│       └── websocket_service.dart
├── providers/              # State management
│   └── auth_provider.dart
└── screens/                # UI screens
    ├── auth/
    ├── dashboard/
    ├── scans/
    ├── findings/
    └── settings/
```

## Features

- **Authentication**: Secure login with JWT tokens
- **Dashboard**: Overview of scans and findings
- **Scans Management**: Create, view, pause, resume scans
- **Findings Viewer**: Browse and filter security findings
- **Real-time Updates**: WebSocket integration for live scan progress
- **Offline Support**: Cached data for offline viewing

## Configuration

### API Configuration

Set API URL at build time:

```bash
flutter run --dart-define=API_BASE_URL=http://localhost:8000
```

Or modify `lib/services/api/api_client.dart`:

```dart
static const String baseUrl = 'http://your-api-url:8000';
```

### WebSocket Configuration

Set WebSocket URL at build time:

```bash
flutter run --dart-define=WS_BASE_URL=ws://localhost:8000
```

Or modify `lib/services/websocket/websocket_service.dart`:

```dart
static const String baseUrl = 'ws://your-websocket-url:8000';
```

## Building for Production

### Android

1. Update `android/app/build.gradle`:
   - Set `versionCode` and `versionName`
   - Configure signing

2. Build release:
```bash
flutter build appbundle --release \
  --dart-define=API_BASE_URL=https://api.yourdomain.com \
  --dart-define=WS_BASE_URL=wss://api.yourdomain.com
```

### iOS

1. Open Xcode:
```bash
open ios/Runner.xcworkspace
```

2. Configure signing and capabilities

3. Build:
```bash
flutter build ios --release \
  --dart-define=API_BASE_URL=https://api.yourdomain.com \
  --dart-define=WS_BASE_URL=wss://api.yourdomain.com
```

## Troubleshooting

### API Connection Issues

- Verify API URL is correct
- Check network permissions in `AndroidManifest.xml` / `Info.plist`
- Ensure backend CORS allows mobile app origin

### Build Issues

- Clean build: `flutter clean`
- Get dependencies: `flutter pub get`
- Check Flutter version: `flutter --version`

## License

See main project LICENSE file.

