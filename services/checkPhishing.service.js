const checkPhishingService = async (url) => {
    if (!url) {
        throw new Error("URL parameter is required");
    }
    try {
        const response = await fetch(`https://phishark.net/api/check-url`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              url: url,
              private_mode: false
            })
        });
        if (!response.ok) {
            throw new Error(`External API error: ${response.statusText}`);
        }
        const data = await response.json();
        if (typeof data.malicious_probability !== 'number') {
            throw new Error("Unable to retrieve phishing probability");
        }
        return data.malicious_probability;
    } catch (error) {
        throw new Error(`Failed to check phishing: ${error.message}`);
    }
}

module.exports = checkPhishingService;

// const main = async () => {
//     const testUrl = "https://www.google.com";
//     try {
//         const result = await checkPhishingService(testUrl);
//         console.log(`Phishing probability for ${testUrl}:`, result);
//     } catch (error) {
//         console.error(error);
//     }
// }

// if (require.main === module) {
//     main().catch(console.error);
// }

//Output example
// 0.45