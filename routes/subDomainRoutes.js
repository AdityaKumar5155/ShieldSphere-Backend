const express = require('express');
const { enumerateSubDomains } = require('../controllers/subDomainController');
const router = express.Router();

router.get('/enumerate', enumerateSubDomains); // /subdomain/enumerate?domain=example.com
router.post('/enumerate', enumerateSubDomains); // JSON { domain, verify, limit, ... }
router.patch('/enumerate/:domain', enumerateSubDomains); // legacy

module.exports = router;