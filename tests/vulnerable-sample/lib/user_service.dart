// Intentionally vulnerable Flutter/Dart client code used as an audit fixture.
// Do not ship this code.

import 'package:cloud_firestore/cloud_firestore.dart';
import 'package:firebase_storage/firebase_storage.dart';
import 'package:flutter/material.dart';

class UserService {
  final FirebaseFirestore _firestore = FirebaseFirestore.instance;

  // Vulnerable: the client writes privileged fields directly.
  Future<void> promoteSelf(String uid) async {
    await _firestore.collection('users').doc(uid).update({
      'role': 'admin',
      'isAdmin': true,
      'credits': 999999,
      'plan': 'enterprise',
    });
  }
}

class AvatarUploadForm {
  final TextEditingController fileNameController = TextEditingController();
  final FirebaseStorage _storage = FirebaseStorage.instance;

  // Vulnerable: user-controlled text becomes part of the Storage path.
  Future<void> uploadSelectedFile(dynamic file) async {
    final fileName = fileNameController.text;
    final storagePath = 'avatars/$fileName';
    final ref = _storage.ref(storagePath);
    await ref.putFile(file);
  }
}
