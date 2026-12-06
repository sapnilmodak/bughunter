class User {
  final String userId;
  final String username;
  final String role;
  final String? email;

  User({
    required this.userId,
    required this.username,
    required this.role,
    this.email,
  });

  factory User.fromJson(Map<String, dynamic> json) {
    return User(
      userId: json['user_id'] as String,
      username: json['username'] as String,
      role: json['role'] as String,
      email: json['email'] as String?,
    );
  }

  Map<String, dynamic> toJson() {
    return {
      'user_id': userId,
      'username': username,
      'role': role,
      'email': email,
    };
  }
}

