const enumerateSubDomainsService = require("../services/enumerateSubDomains.service");

const enumerateSubDomains = async (req, res) => {
    try {
        const domain = (req.body && req.body.domain) || req.query.domain || req.params.domain;
        if (!domain) {
            return res.status(400).json({ error: "Domain parameter is required" });
        }
        // Optional query/body options
        const verify = toBool((req.body && req.body.verify) || req.query.verify);
        const timeoutMs = toInt((req.body && req.body.timeoutMs) || req.query.timeoutMs, 15000);
        const limit = toInt((req.body && req.body.limit) || req.query.limit, 5000);
        const verifyLimit = toInt((req.body && req.body.verifyLimit) || req.query.verifyLimit, 200);
        const retries = toInt((req.body && req.body.retries) || req.query.retries, 2);
        const sources = parseSources((req.body && req.body.sources) || req.query.sources);

        const subDomains = await enumerateSubDomainsService(domain, { verify, timeoutMs, limit, verifyLimit, retries, sources });
        return res.status(200).json({ success: true, data: subDomains });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

function toBool(v) { if (v === undefined) return false; return v === true || v === 'true' || v === '1'; }
function toInt(v, d) { const n = parseInt(v, 10); return Number.isFinite(n) ? n : d; }
function parseSources(v) { if (!v) return ['crtsh','bufferover']; if (Array.isArray(v)) return v; return String(v).split(',').map(s => s.trim()).filter(Boolean); }

module.exports = { enumerateSubDomains };