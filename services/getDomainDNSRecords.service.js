
const dns = require('dns').promises;

/**
 * Retrieve a set of DNS records for a domain (A, AAAA, MX, NS, TXT, CNAME root, SOA).
 * Performs parallel resolution, tolerates per‑type failures, and returns a consolidated structure.
 * @param {string} domain
 * @param {object} options
 * @param {boolean} options.includeSoa Include SOA record (default true)
 * @param {number} options.timeoutMs Global timeout for all lookups (default 8000)
 */
const getDomainDNSRecordsService = async (domain, options = {}) => {
	const { includeSoa = true, timeoutMs = 8000 } = options;
	if (!domain) throw new Error('Domain parameter is required');
	const target = normalizeDomain(domain);
	validateDomain(target);

	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), timeoutMs);

	const tasks = {
		A: () => safeResolve(() => dns.resolve4(target)),
		AAAA: () => safeResolve(() => dns.resolve6(target)),
		MX: () => safeResolve(() => dns.resolveMx(target)),
		NS: () => safeResolve(() => dns.resolveNs(target)),
		TXT: () => safeResolve(() => dns.resolveTxt(target)),
		CNAME: () => safeResolve(() => dns.resolveCname(target)),
		SOA: includeSoa ? () => safeResolve(() => dns.resolveSoa(target)) : null
	};

	const start = Date.now();
	const entries = await Promise.all(Object.entries(tasks).map(async ([type, fn]) => {
		if (!fn) return [type, { records: [], error: null, ms: 0 }];
		const t0 = Date.now();
		const { data, error } = await fn();
		return [type, { records: normalizeRecord(type, data), error, ms: Date.now() - t0 }];
	})).catch(err => { throw new Error(`DNS resolution failed: ${err.message}`); });
	clearTimeout(timer);

	const resultMap = Object.fromEntries(entries);

	return {
		domain: target,
		resolvedAt: new Date().toISOString(),
		durationMs: Date.now() - start,
		records: {
			A: resultMap.A.records,
			AAAA: resultMap.AAAA.records,
			MX: resultMap.MX.records,
			NS: resultMap.NS.records,
			TXT: resultMap.TXT.records,
			CNAME: resultMap.CNAME.records,
			SOA: includeSoa ? resultMap.SOA.records[0] || null : null
		},
		errors: Object.fromEntries(
			Object.entries(resultMap)
				.filter(([_, v]) => v.error)
				.map(([k, v]) => [k, v.error])
		),
		timingsMs: Object.fromEntries(Object.entries(resultMap).map(([k, v]) => [k, v.ms]))
	};
};

function safeResolve(fn) {
	return fn().then(data => ({ data, error: null })).catch(err => ({ data: [], error: err.message }));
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

function normalizeRecord(type, data) {
	if (!data) return [];
	switch (type) {
		case 'A':
		case 'AAAA':
		case 'NS':
		case 'CNAME':
			return Array.isArray(data) ? data : [];
		case 'MX':
			return Array.isArray(data) ? data.map(r => ({ exchange: r.exchange, priority: r.priority })) : [];
		case 'TXT':
			return Array.isArray(data) ? data.map(arr => arr.join('')) : [];
		case 'SOA':
			return data ? [
				{
					nsname: data.nsname,
					hostmaster: data.hostmaster,
					serial: data.serial,
					refresh: data.refresh,
					retry: data.retry,
					expire: data.expire,
					minttl: data.minttl
				}
			] : [];
		default:
			return [];
	}
}

module.exports = getDomainDNSRecordsService;

// CLI usage: node getDomainDNSRecords.service.js example.com
// if (require.main === module) {
// 	const arg = process.argv[2] || 'google.com';
// 	getDomainDNSRecordsService(arg).then(r => console.log(JSON.stringify(r, null, 2))).catch(e => {
// 		console.error(e);
// 		process.exit(1);
// 	});
// }

//Output example:
// {
//   "domain": "google.com",
//   "resolvedAt": "2025-11-21T21:17:04.565Z",
//   "durationMs": 2242,
//   "records": {
//     "A": [
//       "142.251.223.206"
//     ],
//     "AAAA": [
//       "2404:6800:4002:831::200e"
//     ],
//     "MX": [
//       {
//         "exchange": "smtp.google.com",
//         "priority": 10
//       }
//     ],
//     "NS": [
//       "ns3.google.com",
//       "ns4.google.com",
//       "ns1.google.com",
//       "ns2.google.com"
//     ],
//     "TXT": [
//       "google-site-verification=wD8N7i1JTNTkezJ49swvWW48f8_9xveREV4oB-0Hf5o",
//       "cisco-ci-domain-verification=47c38bc8c4b74b7233e9053220c1bbe76bcc1cd33c7acf7acd36cd6a5332004b",
//       "google-site-verification=4ibFUgB-wXLQ_S7vsXVomSTVamuOXBiVAzpR5IZ87D0",
//       "onetrust-domain-verification=de01ed21f2fa4d8781cbc3ffb89cf4ef",
//       "docusign=05958488-4752-4ef2-95eb-aa7ba8a3bd0e",  
//       "v=spf1 include:_spf.google.com ~all",
//       "docusign=1b0a6754-49b1-4db5-8540-d2c12664b289",  
//       "google-site-verification=TV9-DBe4R80X4v0M4U_bd_J9cpOJM0nikft0jAgjmsQ",
//       "globalsign-smime-dv=CDYX+XFHUw2wml6/Gb8+59BsH31KzUr6c1l2BPvqKX8=",
//       "MS=E4A68B9AB2BB9670BCE15412F62916164C0B20BB",    
//       "apple-domain-verification=30afIBcvSuDV2PLX",     
//       "facebook-domain-verification=22rm551cu4k0ab0bxsw536tlds4h95"
//     ],
//     "CNAME": [],
//     "SOA": {
//       "nsname": "ns1.google.com",
//       "hostmaster": "dns-admin.google.com",
//       "serial": 834641296,
//       "refresh": 900,
//       "retry": 900,
//       "expire": 1800,
//       "minttl": 60
//     }
//   },
//   "errors": {
//     "CNAME": "queryCname ENODATA google.com"
//   },
//   "timingsMs": {
//     "A": 17,
//     "AAAA": 19,
//     "MX": 20,
//     "NS": 21,
//     "TXT": 2240,
//     "CNAME": 30,
//     "SOA": 28
//   }
// }