const express = require('express');
const router = express.Router();
const { checkPhishing } = require('../controllers/phishingController');

// Accept multiple styles for convenience         // /phishing/check?url=...         // JSON body { url }
router.patch('/check/:url', checkPhishing);    // legacy path param

module.exports = router;