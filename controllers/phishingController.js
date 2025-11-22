const checkPhishingService = require("../services/checkPhishing.service");

const checkPhishing = async (req, res) => {
    const url = req.params.url;
    if (!url) {
        return res.status(400).json({ error: "URL parameter is required" });
    }
    try {
        const phishingProbability = await checkPhishingService(url);
        return res.status(200).json({
            success: true,
            data: phishingProbability
        });
    } catch (error) {
        console.error("Error checking phishing:", error);
        return res.status(500).json({ error: error.message });
    }
};

module.exports = { checkPhishing };