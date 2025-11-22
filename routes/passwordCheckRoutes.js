const express = require('express');
const router = express.Router();
const { checkPasswordStrength } = require('../controllers/passwordCheckController');

router.get('/check', checkPasswordStrength);      // /password/check?password=...
router.post('/check', checkPasswordStrength);     // JSON body { password }
router.patch('/check/:password', checkPasswordStrength); // legacy path param

module.exports = router;