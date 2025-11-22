const getDomainDNSRecordsService = require("../services/getDomainDNSRecords.service");
const getDomainWhoisService = require("../services/getDomainWhois.service");

const getDomainInfo = async (req, res) => {
    try {
        const domain = (req.body && req.body.domain) || req.query.domain || req.params.domain;
        if (!domain) {
            return res.status(400).json({ error: "Domain parameter is required" });
        }
        const whoisInfo = await getDomainWhoisService(domain);
        const dnsRecords = await getDomainDNSRecordsService(domain);
        return res.status(200).json({
            success: true,
            data: {
                whois: whoisInfo,
                dns: dnsRecords
            }
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

module.exports = { getDomainInfo };