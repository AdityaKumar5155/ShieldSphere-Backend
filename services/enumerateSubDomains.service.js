
const https = require('https');
const dns = require('dns').promises;

const enumerateSubDomainsService = async (domain, options = {}) => {
    const { timeoutMs = 15000, limit = 5000, verify = false, verifyLimit = 200, retries = 2, sources = ['crtsh','bufferover'] } = options;
    try {
        const root = normalizeDomain(domain);
        validateDomain(root);
            let allNames = [];
            let lastErr = null;
            for (const src of sources) {
                try {
                    if (src === 'crtsh') {
                        const crt = await fetchWithRetries(() => fetchCrtSh(root, timeoutMs), retries);
                        allNames = allNames.concat(crt);
                    } else if (src === 'bufferover') {
                        const bo = await fetchWithRetries(() => fetchBufferOver(root, timeoutMs), retries);
                        allNames = allNames.concat(bo);
                    }
                } catch (e) {
                    lastErr = e;
                }
            }
            if (allNames.length === 0 && lastErr) throw lastErr;
            const unique = dedupeAndFilter(allNames, root).slice(0, limit);

        // let verification = undefined;
        // if (verify && unique.length) {
        //     const slice = unique.slice(0, Math.min(verifyLimit, unique.length));
        //     const checks = await Promise.all(slice.map(async h => [h, await hasDns(h)]));
        //     verification = Object.fromEntries(checks);
        // }

        return {
            domain: root,
            count: unique.length,
            subdomains: unique,
            // verification
        };
    } catch (error) {
        throw new Error("Failed to enumerate subdomains: " + error.message);
    }
}

function normalizeDomain(input) {
    return String(input)
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '')
        .replace(/:[0-9]+$/, '');
}

function validateDomain(d) {
    const re = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$/;
    if (!re.test(d)) throw new Error('Invalid domain format');
}

function fetchCrtSh(domain, timeoutMs) {
    const url = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`;
    return new Promise((resolve, reject) => {
        const req = https.get(url, {
            headers: {
                'User-Agent': 'ShieldSphereSubEnum/1.0',
                'Accept': 'application/json'
            }
        }, (res) => {
            let data = '';
            res.on('data', chunk => (data += chunk));
            res.on('end', () => {
                if (res.statusCode && res.statusCode >= 400) {
                    return reject(new Error(`crt.sh returned ${res.statusCode}`));
                }
                try {
                    const arr = JSON.parse(data);
                    if (!Array.isArray(arr)) return resolve([]);
                    const names = [];
                    for (const row of arr) {
                        const fields = [row.common_name, row.name_value].filter(Boolean);
                        for (const f of fields) {
                            // name_value can contain multiple names separated by newlines
                            String(f).split(/\n+/).forEach(n => names.push(n));
                        }
                    }
                    resolve(names);
                } catch (e) {
                    reject(new Error('Failed to parse crt.sh JSON'));
                }
            });
        });
        req.on('error', reject);
        req.setTimeout(timeoutMs, () => req.destroy(new Error('crt.sh request timeout')));
    });
}

function fetchBufferOver(domain, timeoutMs) {
    const url = `https://dns.bufferover.run/dns?q=.${encodeURIComponent(domain)}`;
    return new Promise((resolve, reject) => {
        const req = https.get(url, {
            headers: {
                'User-Agent': 'ShieldSphereSubEnum/1.0',
                'Accept': 'application/json'
            }
        }, (res) => {
            let data = '';
            res.on('data', chunk => (data += chunk));
            res.on('end', () => {
                if (res.statusCode && res.statusCode >= 400) {
                    return reject(new Error(`BufferOver returned ${res.statusCode}`));
                }
                try {
                    const json = JSON.parse(data);
                    const buckets = ['FDNS_A', 'FDNS_AAAA', 'RDNS', 'FDNS_CNAME'];
                    const names = [];
                    buckets.forEach(b => {
                        if (Array.isArray(json[b])) {
                            json[b].forEach(entry => {
                                const parts = String(entry).split(',');
                                const host = (parts.length > 1 ? parts[1] : parts[0]).trim();
                                if (host) names.push(host);
                            });
                        }
                    });
                    resolve(names);
                } catch (e) {
                    reject(new Error('Failed to parse BufferOver JSON'));
                }
            });
        });
        req.on('error', reject);
        req.setTimeout(timeoutMs, () => req.destroy(new Error('BufferOver request timeout')));
    });
}

function dedupeAndFilter(names, root) {
    const out = new Set();
    for (let n of names || []) {
        n = String(n).trim().toLowerCase().replace(/\.$/, '');
        if (!n) continue;
        if (n.startsWith('*.')) n = n.slice(2);
        if (!n.endsWith('.' + root)) continue;
        if (n === root) continue;
        out.add(n);
    }
    return Array.from(out).sort();
}

async function hasDns(host) {
    try {
        const [a, aaaa] = await Promise.all([
            dns.resolve4(host).then(x => x.length > 0).catch(() => false),
            dns.resolve6(host).then(x => x.length > 0).catch(() => false)
        ]);
        return a || aaaa;
    } catch {
        return false;
    }
}

module.exports = enumerateSubDomainsService;

// if (require.main === module) {
//     const arg = process.argv[2] || 'youtube.com';
//         enumerateSubDomainsService(arg, { verify: true, verifyLimit: 50, retries: 3, timeoutMs: 20000 })
//         .then(r => console.log(JSON.stringify(r, null, 2)))
//         .catch(e => { console.error(e); process.exit(1); });
//     }

    function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
    async function fetchWithRetries(fn, retries = 2, baseDelay = 600) {
        let attempt = 0, lastErr;
        while (attempt <= retries) {
            try { return await fn(); }
            catch (e) {
                lastErr = e;
                if (attempt === retries) break;
                await sleep(baseDelay * Math.pow(2, attempt));
                attempt++;
            }
        }
        throw lastErr || new Error('All retries failed');
    }


//Output Example:
// {
//   "domain": "youtube.com",
//   "count": 21,
//   "subdomains": [
//     "admin.youtube.com",
//     "ads.youtube.com",
//     "c.youtube.com",
//     "cache1.c.youtube.com",
//     "cache2.c.youtube.com",
//     "cache3.c.youtube.com",
//     "cache4.c.youtube.com",
//     "cache5.c.youtube.com",
//     "cache6.c.youtube.com",
//     "cache7.c.youtube.com",
//     "cache8.c.youtube.com",
//     "cctldtest.youtube.com",
//     "cms.youtube.com",
//     "cyc.youtube.com",
//     "gdata.youtube.com",
//     "misc-sni.youtube.com",
//     "partner.youtube.com",
//     "sandbox.youtube.com",
//     "uberproxy-san.youtube.com",
//     "upload.youtube.com",
//     "uploads.stage.gdata.youtube.com"
//   ]
// }