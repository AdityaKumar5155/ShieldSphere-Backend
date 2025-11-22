const checkPasswordService = require("../services/checkPassword.service");

const checkPasswordStrength = async (req, res) => {
    try {
        const password = (req.body && req.body.password) || req.query.password || req.params.password;
        if (!password) {
            return res.status(400).json({ error: "Password parameter is required" });
        }
        const strength = await checkPasswordService(password);
        return res.status(200).json({ success: true, data: strength });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
}

module.exports = { checkPasswordStrength };