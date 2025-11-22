const https = require('https');
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const _cache = new Map(); // key -> { expires, data }

/**
 * Fetch basic WHOIS / RDAP info for a domain using public RDAP service.
 * Returns normalized structured data for downstream modules.
 * NOTE: This relies on rdap.org aggregation; for production you may want
 * a dedicated WHOIS provider with rate limits & SLA.
 */
const getDomainWhoisService = async (domain, options = {}) => {
    const {
        includeRaw = false,
        includeNotices = false,
        includeSecureDNS = true,
        project = null // array of field names to return; null = default set
    } = options;

    if (!domain) {
        throw new Error('Domain parameter is required');
    }
    try {
        const normalized = normalizeDomain(domain);
        validateDomain(normalized);
        const rdapJson = await fetchRdap(normalized);
        const parsed = parseRdap(rdapJson);
        const base = {
            domain: normalized,
            registrar: parsed.registrar || null,
            creationDate: parsed.creationDate || null,
            expirationDate: parsed.expirationDate || null,
            status: parsed.status || [],
            nameServers: parsed.nameServers || [],
            estimatedAgeDays: parsed.estimatedAgeDays,
            secureDNS: includeSecureDNS ? parsed.secureDNS : undefined,
            notices: includeNotices ? parsed.notices : undefined,
            rawRdap: includeRaw ? parsed.raw : undefined
        };
        if (Array.isArray(project) && project.length) {
            // Return only projected subset (preserve order)
            const projected = {};
            project.forEach(k => { if (k in base) projected[k] = base[k]; });
            return projected;
        }
        return base;
    } catch (error) {
        throw new Error(`Failed to fetch WHOIS data: ${error.message}`);
    }
};

function normalizeDomain(input) {
    return String(input)
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '') // strip path
        .replace(/:[0-9]+$/, ''); // strip port
}

function validateDomain(d) {
    // Basic domain pattern (not exhaustive for all TLDs / punycode)
    const re = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$/;
    if (!re.test(d)) {
        throw new Error('Invalid domain format');
    }
}

function fetchRdap(domain) {
    const cacheKey = `rdap:${domain}`;
    const cached = _cache.get(cacheKey);
    if (cached && cached.expires > Date.now()) {
        return Promise.resolve(cached.data);
    }
    const tld = domain.split('.').pop();
    const endpoints = buildRdapEndpointList(domain, tld);
    let lastErr;
    let idx = 0;
    function attemptNext() {
        if (idx >= endpoints.length) {
            return Promise.reject(lastErr || new Error('RDAP lookup failed (all endpoints)'));
        }
        const url = endpoints[idx++];
        return doHttpsJson(url).then(json => {
            _cache.set(cacheKey, { expires: Date.now() + CACHE_TTL_MS, data: json });
            return json;
        }).catch(err => {
            lastErr = err;
            return attemptNext();
        });
    }
    return attemptNext();
}

function buildRdapEndpointList(domain, tld) {
    const encoded = encodeURIComponent(domain);
    const list = [
        `https://rdap.org/domain/${encoded}`
    ];
    const perTld = {
        com: `https://rdap.verisign.com/com/v1/domain/${encoded}`,
        net: `https://rdap.verisign.com/net/v1/domain/${encoded}`,
        org: `https://rdap.publicinterestregistry.net/rdap/domain/${encoded}`,
        info: `https://rdap.afilias.net/rdap/domain/${encoded}`,
        io: `https://rdap.nic.io/domain/${encoded}`,
        xyz: `https://rdap.nic.xyz/domain/${encoded}`,
        co: `https://rdap.nic.co/domain/${encoded}`
    };
    if (perTld[tld]) list.push(perTld[tld]);
    return list;
}

function doHttpsJson(url) {
    return new Promise((resolve, reject) => {
        const req = https.get(url, {
            headers: {
                'User-Agent': 'ShieldSphereRDAP/1.0 (+https://shieldsphere.example)',
                'Accept': 'application/json'
            }
        }, (res) => {
            let data = '';
            res.on('data', chunk => (data += chunk));
            res.on('end', () => {
                if (res.statusCode && res.statusCode >= 400) {
                    return reject(new Error(`RDAP endpoint ${url} returned ${res.statusCode}`));
                }
                try {
                    resolve(JSON.parse(data));
                } catch (e) {
                    reject(new Error('Failed to parse RDAP response JSON'));
                }
            });
        });
        req.on('error', reject);
        req.setTimeout(8000, () => {
            req.destroy(new Error('RDAP request timeout'));
        });
    });
}

function parseRdap(json) {
    if (!json || typeof json !== 'object') return {};
    const events = Array.isArray(json.events) ? json.events : [];
    const creationEvent = events.find(e => e.eventAction === 'registration');
    const expirationEvent = events.find(e => e.eventAction === 'expiration');
    const nameServers = Array.isArray(json.nameservers)
        ? json.nameservers.map(ns => ns.ldhName).filter(Boolean)
        : [];
    const registrarObj = Array.isArray(json.entities)
        ? json.entities.find(e => (e.roles || []).includes('registrar'))
        : null;
    const registrar = registrarObj && registrarObj.vcardArray && Array.isArray(registrarObj.vcardArray)
        ? extractRegistrarName(registrarObj.vcardArray)
        : null;
    const creationDate = creationEvent && creationEvent.eventDate || null;
    const expirationDate = expirationEvent && expirationEvent.eventDate || null;
    const status = Array.isArray(json.status) ? json.status : [];
    const estimatedAgeDays = creationDate ? diffInDays(new Date(creationDate), new Date()) : null;
    // Secure DNS minimal extraction
    let secureDNS = undefined;
    if (json.secureDNS) {
        secureDNS = {
            signed: !!json.secureDNS.delegationSigned,
            dsKeys: Array.isArray(json.secureDNS.dsData) ? json.secureDNS.dsData.map(d => ({ keyTag: d.keyTag, algorithm: d.algorithm })) : []
        };
    }
    // Notices minimal extraction (titles only)
    let notices = undefined;
    if (Array.isArray(json.notices)) {
        notices = json.notices.map(n => ({ title: n.title, links: (n.links || []).map(l => l.href).slice(0,2) }));
    }
    return {
        registrar,
        creationDate,
        expirationDate,
        status,
        nameServers,
        estimatedAgeDays,
        secureDNS,
        notices,
        raw: json
    };
}

function extractRegistrarName(vcardArray) {
    try {
        // vcardArray format: ["vcard", [["version",{},"text","4.0"], ["fn",{},"text","Registrar Name"], ...]]
        const entries = vcardArray[1];
        const fnEntry = entries.find(e => e[0] === 'fn');
        return fnEntry ? fnEntry[3] : null;
    } catch { return null; }
}

function diffInDays(a, b) {
    const MS_PER_DAY = 86400000;
    return Math.floor((b - a) / MS_PER_DAY);
}

module.exports = getDomainWhoisService;

// if (require.main === module) {
//     const arg = process.argv[2] || 'google.com';
//     getDomainWhoisService(arg, { includeRaw: false, includeNotices: false })
//         .then(r => console.log(JSON.stringify(r, null, 2)))
//         .catch(e => { console.error(e); process.exit(1); });
// }

//Output example:
// {
//   "domain": "google.com",
//   "registrar": "MarkMonitor Inc.",
//   "creationDate": "1997-09-15T04:00:00Z",
//   "expirationDate": "2028-09-14T04:00:00Z",
//   "status": [
//     "client delete prohibited",
//     "client transfer prohibited",
//     "client update prohibited",
//     "server delete prohibited",
//     "server transfer prohibited",
//     "server update prohibited"
//   ],
//   "nameServers": [
//     "NS1.GOOGLE.COM",
//     "NS2.GOOGLE.COM",
//     "NS3.GOOGLE.COM",
//     "NS4.GOOGLE.COM"
//   ],
//   "estimatedAgeDays": 10294,
//   "secureDNS": {
//     "signed": false,
//     "dsKeys": []
//   }
// }