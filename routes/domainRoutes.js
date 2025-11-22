const express = require('express');
const router = express.Router();
const { getDomainInfo } = require('../controllers/domainController');

// Multiple styles supported
router.get('/info', getDomainInfo);          // /domain/info?domain=example.com
router.post('/info', getDomainInfo);         // JSON body { domain }
router.patch('/info/:domain', getDomainInfo); // legacy path param

module.exports = router;