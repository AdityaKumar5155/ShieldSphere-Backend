const passwordStrength = Object.freeze({
    WEAK: 'Weak',
    MEDIUM: 'Medium',
    STRONG: 'Strong',
    VERY_STRONG: 'Very Strong'
})

const formatDuration = (seconds) => {
    if (!isFinite(seconds) || seconds < 0) return 'N/A';
    const units = [
        { s: 1, label: 'sec' },
        { s: 60, label: 'min' },
        { s: 3600, label: 'hr' },
        { s: 86400, label: 'day' },
        { s: 31557600, label: 'year' },
        { s: 3155760000, label: 'century' }
    ];
    let value = seconds;
    let label = 'sec';
    for (let i = 0; i < units.length; i++) {
        if (seconds >= units[i].s) {
            value = seconds / units[i].s;
            label = units[i].label;
        } else break;
    }
    if (value > 1000 && label !== 'century') {
        // escalate to next larger unit when huge
        const next = units.find(u => u.s > (units.find(x => x.label === label) || { s: Infinity }).s);
        if (next) {
            value = seconds / next.s;
            label = next.label;
        }
    }
    return `${value.toFixed(2)} ${label}`;
};

const estimateCharsetSize = (password) => {
    let size = 0;
    if (/[a-z]/.test(password)) size += 26;
    if (/[A-Z]/.test(password)) size += 26;
    if (/[0-9]/.test(password)) size += 10;
    if (/[^A-Za-z0-9]/.test(password)) {
        // Rough typical symbol set size
        size += 32;
    }
    return size || 1;
};

const classifyStrength = (bits) => {
    if (bits < 28) return passwordStrength.WEAK;
    if (bits < 36) return passwordStrength.MEDIUM;
    if (bits < 60) return passwordStrength.STRONG;
    return passwordStrength.VERY_STRONG;
};

const attemptsPerSecondProfiles = Object.freeze({
    onlineThrottling: 100 / 3600,          // 100 attempts per hour throttled
    onlineNoThrottling: 10,                // 10 attempts per second (basic rate)
    offlineSlowHashing: 1_000,             // PBKDF2/bcrypt style ~1K H/s
    offlineFastHashing: 10_000_000_000     // Fast GPU/ASIC for unsalted MD5/SHA1
});

const checkPasswordService = async (password) => {
    try {
        const pwd = String(password || '');
        const length = pwd.length;
        const charsetSize = estimateCharsetSize(pwd);
        const combinations = BigInt(charsetSize) ** BigInt(length);
        const entropyBits = length === 0 ? 0 : length * Math.log2(charsetSize);
        const strength = classifyStrength(entropyBits);

        const toSeconds = (attemptsPerSecond) => {
            if (attemptsPerSecond <= 0) return Infinity;
            // Use Number for seconds if convertible; fallback to Infinity if too large
            const seconds = Number(combinations) / attemptsPerSecond;
            if (!isFinite(seconds) || seconds > 1e308) return Infinity;
            return seconds;
        };

        const bruteForceTimes = {
            onlineThrottling: formatDuration(toSeconds(attemptsPerSecondProfiles.onlineThrottling)),
            onlineNoThrottling: formatDuration(toSeconds(attemptsPerSecondProfiles.onlineNoThrottling)),
            offlineSlowHashing: formatDuration(toSeconds(attemptsPerSecondProfiles.offlineSlowHashing)),
            offlineFastHashing: formatDuration(toSeconds(attemptsPerSecondProfiles.offlineFastHashing))
        };

        return {
            password: pwd,
            length,
            charsetSize,
            entropyBits: Number(entropyBits.toFixed(2)),
            strength,
            combinations: combinations.toString(),
            bruteForceTimes
        };
    } catch (error) {
        throw new Error(`Failed to check password strength: ${error.message}`);
    }
};

module.exports = checkPasswordService;

// const main = async () => {
//     const testPasswords = [
//         '',
//         'password',
//         'P@ssw0rd',
//         'CorrectHorseBatteryStaple',
//         'Tr0ub4dor&3',
//         'aVery$trongP@ssw0rd123!'
//     ];
//     for (const pwd of testPasswords) {
//         const result = await checkPasswordService(pwd);
//         console.log(result);
//     }
// }

// if (require.main === module) {
//     main().catch(console.error);
// }


//Output example:
// {
//   password: 'CorrectHorseBatteryStaple',
//   length: 25,
//   charsetSize: 52,
//   entropyBits: 142.51,
//   strength: 'Very Strong',
//   combinations: '7944811378381907919170379739856654861074432',
//   bruteForceTimes: {
//     onlineThrottling: '9.063211702466243e+34 century',  
//     onlineNoThrottling: '2.517558806240623e+32 century',
//     offlineSlowHashing: '2.517558806240623e+30 century',
//     offlineFastHashing: '2.5175588062406232e+23 century'
//   }
// }