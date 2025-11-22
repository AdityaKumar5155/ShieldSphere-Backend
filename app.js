const express = require('express');
const bodyParser = require('body-parser');
const serverless = require('serverless-http');
const cors = require('cors');
const app = express();

app.use(bodyParser.json());
app.use(cors());

const phishingRoutes = require('./routes/phishingRoutes');
const passwordCheckRoutes = require('./routes/passwordCheckRoutes');
const domainRoutes = require('./routes/domainRoutes');
const subDomainRoutes = require('./routes/subDomainRoutes');

app.use('/phishing', phishingRoutes);
app.use('/password', passwordCheckRoutes);
app.use('/domain', domainRoutes);
app.use('/subdomain', subDomainRoutes);

module.exports.handler = serverless(app);