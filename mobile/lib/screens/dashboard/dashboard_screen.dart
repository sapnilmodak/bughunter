import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../../providers/auth_provider.dart';
import '../scans/scans_list_screen.dart';
import '../findings/findings_list_screen.dart';
import '../settings/settings_screen.dart';

class DashboardScreen extends StatefulWidget {
  const DashboardScreen({super.key});

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  int _selectedIndex = 0;

  final List<Widget> _screens = [
    const DashboardHome(),
    const ScansListScreen(),
    const FindingsListScreen(),
    const SettingsScreen(),
  ];

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            Image.asset(
              'assets/anaveshak-logo.png',
              width: 32,
              height: 32,
            ),
            const SizedBox(width: 8),
            const Text('ANAVESHAK'),
          ],
        ),
        actions: [
          Consumer<AuthProvider>(
            builder: (context, authProvider, _) {
              if (authProvider.user != null) {
                return Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 16),
                  child: Center(
                    child: Text(
                      authProvider.user!.username,
                      style: const TextStyle(fontSize: 14),
                    ),
                  ),
                );
              }
              return const SizedBox.shrink();
            },
          ),
        ],
      ),
      drawer: _buildDrawer(context),
      body: _screens[_selectedIndex],
      bottomNavigationBar: NavigationBar(
        selectedIndex: _selectedIndex,
        onDestinationSelected: (index) {
          setState(() {
            _selectedIndex = index;
          });
        },
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.dashboard_outlined),
            selectedIcon: Icon(Icons.dashboard),
            label: 'Dashboard',
          ),
          NavigationDestination(
            icon: Icon(Icons.scanner_outlined),
            selectedIcon: Icon(Icons.scanner),
            label: 'Scans',
          ),
          NavigationDestination(
            icon: Icon(Icons.bug_report_outlined),
            selectedIcon: Icon(Icons.bug_report),
            label: 'Findings',
          ),
          NavigationDestination(
            icon: Icon(Icons.settings_outlined),
            selectedIcon: Icon(Icons.settings),
            label: 'Settings',
          ),
        ],
      ),
    );
  }

  Widget _buildDrawer(BuildContext context) {
    return Drawer(
      child: ListView(
        padding: EdgeInsets.zero,
        children: [
          DrawerHeader(
            decoration: const BoxDecoration(
              color: Color(0xFFFF9933), // Saffron
            ),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                Image.asset(
                  'assets/anaveshak-logo.png',
                  width: 80,
                  height: 80,
                ),
                const SizedBox(height: 8),
                const Text(
                  'ANAVESHAK',
                  style: TextStyle(
                    color: Colors.white,
                    fontSize: 24,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ],
            ),
          ),
          _buildDrawerItem(context, Icons.dashboard, 'Dashboard', () {
            Navigator.pop(context);
            setState(() => _selectedIndex = 0);
          }),
          _buildDrawerItem(context, Icons.scanner, 'Scans', () {
            Navigator.pop(context);
            setState(() => _selectedIndex = 1);
          }),
          _buildDrawerItem(context, Icons.bug_report, 'Findings', () {
            Navigator.pop(context);
            setState(() => _selectedIndex = 2);
          }),
          const Divider(),
          _buildDrawerItem(context, Icons.schedule, 'Schedules', null),
          _buildDrawerItem(context, Icons.memory, 'Binary Analysis', null),
          _buildDrawerItem(context, Icons.analytics, 'Analytics', null),
          _buildDrawerItem(context, Icons.description, 'Reports', null),
          _buildDrawerItem(context, Icons.build, 'Tools', null),
          _buildDrawerItem(context, Icons.search, 'Search', null),
          _buildDrawerItem(context, Icons.file_text, 'Templates', null),
          _buildDrawerItem(context, Icons.code, 'Payloads', null),
          _buildDrawerItem(context, Icons.shield, 'Rules', null),
          _buildDrawerItem(context, Icons.timeline, 'Activity', null),
          _buildDrawerItem(context, Icons.people, 'Workspaces', null),
          _buildDrawerItem(context, Icons.notifications, 'Notifications', null),
          _buildDrawerItem(context, Icons.webhook, 'Webhooks', null),
          _buildDrawerItem(context, Icons.extension, 'Integrations', null),
          _buildDrawerItem(context, Icons.people_outline, 'Users', null),
          _buildDrawerItem(context, Icons.vpn_key, 'API Keys', null),
          _buildDrawerItem(context, Icons.monitor, 'Sessions', null),
          _buildDrawerItem(context, Icons.folder, 'Files', null),
          _buildDrawerItem(context, Icons.backup, 'Backup', null),
          _buildDrawerItem(context, Icons.archive, 'Archive', null),
          _buildDrawerItem(context, Icons.access_time, 'Retention', null),
          _buildDrawerItem(context, Icons.computer, 'System', null),
          _buildDrawerItem(context, Icons.inventory, 'Status', null),
          _buildDrawerItem(context, Icons.extension_outlined, 'Extensions', null),
          _buildDrawerItem(context, Icons.download, 'Export', null),
          _buildDrawerItem(context, Icons.radio, 'Realtime', null),
          _buildDrawerItem(context, Icons.security, 'Audit Logs', null),
          const Divider(),
          _buildDrawerItem(context, Icons.settings, 'Settings', () {
            Navigator.pop(context);
            setState(() => _selectedIndex = 3);
          }),
        ],
      ),
    );
  }

  Widget _buildDrawerItem(BuildContext context, IconData icon, String title, VoidCallback? onTap) {
    return ListTile(
      leading: Icon(icon),
      title: Text(title),
      onTap: onTap ?? () {
        Navigator.pop(context);
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('$title - Coming soon')),
        );
      },
    );
  }
}

class DashboardHome extends StatelessWidget {
  const DashboardHome({super.key});

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Text(
          'Dashboard',
          style: Theme.of(context).textTheme.headlineMedium,
        ),
        const SizedBox(height: 24),
        Row(
          children: [
            Expanded(
              child: _StatCard(
                title: 'Total Scans',
                value: '0',
                icon: Icons.scanner,
                color: Colors.blue,
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: _StatCard(
                title: 'Active Scans',
                value: '0',
                icon: Icons.play_circle,
                color: Colors.green,
              ),
            ),
          ],
        ),
        const SizedBox(height: 16),
        Row(
          children: [
            Expanded(
              child: _StatCard(
                title: 'Total Findings',
                value: '0',
                icon: Icons.bug_report,
                color: Colors.orange,
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: _StatCard(
                title: 'Critical',
                value: '0',
                icon: Icons.warning,
                color: Colors.red,
              ),
            ),
          ],
        ),
      ],
    );
  }
}

class _StatCard extends StatelessWidget {
  final String title;
  final String value;
  final IconData icon;
  final Color color;

  const _StatCard({
    required this.title,
    required this.value,
    required this.icon,
    required this.color,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(icon, color: color, size: 32),
            const SizedBox(height: 8),
            Text(
              value,
              style: Theme.of(context).textTheme.headlineSmall?.copyWith(
                    fontWeight: FontWeight.bold,
                  ),
            ),
            Text(
              title,
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
        ),
      ),
    );
  }
}

