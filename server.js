require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcrypt');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const mongoSanitize = require('express-mongo-sanitize');

const app = express();

app.set('trust proxy', 1);

// 🚨 1. CORS MUST BE FIRST 🚨
app.use(cors({
    origin: [
        'https://zambet.site', 'http://zambet.site', 'https://www.zambet.site',
        'https://zambetsiteadmin.vercel.app',
        // Local development (frontend on 8080/5500, API on 5113)
        'http://localhost:8080', 'http://127.0.0.1:8080',
        'http://localhost:5500', 'http://127.0.0.1:5500'
    ],
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization']
}));

// 🚨 2. Security and Parsers go NEXT 🚨
app.use(helmet());
app.use(express.json());

app.use((req, res, next) => {
    Object.defineProperty(req, 'query', {
        value: { ...req.query },
        writable: true, configurable: true, enumerable: true
    });
    next();
});

app.use(mongoSanitize());

const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, max: 30000,
    message: { error: "Too many requests from this IP, please try again later." }
});
app.use('/api/', apiLimiter);

const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/zambet';

mongoose.connect(MONGO_URI)
  .then(async () => {
      console.log('✅ MongoDB Connected Successfully');
      try {
          await mongoose.connection.collection('bets').dropIndex('bookingCode_1');
          console.log('✅ Cleared legacy strict booking code index.');
      } catch (e) {}
      startAviatorEngine();
  })
  .catch(err => console.error('❌ MongoDB Connection Error:', err));

// ==========================================
// TELEGRAM HELPERS (DUAL BOT SETUP)
// ==========================================

const sendTelegramMessage = async (message, target = 'deposit') => {
    let token, chatId;
    if (target === 'bet') {
        token = process.env.TELEGRAM_BET_BOT_TOKEN;
        chatId = process.env.TELEGRAM_BET_CHAT_ID;
    } else {
        token = process.env.TELEGRAM_DEPOSIT_BOT_TOKEN;
        chatId = process.env.TELEGRAM_DEPOSIT_CHAT_ID;
    }
    if (!token || !chatId) return;
    try {
        await axios.post(`https://api.telegram.org/bot${token}/sendMessage`, {
            chat_id: chatId, text: message, parse_mode: 'HTML'
        });
    } catch (err) { console.error("❌ Telegram notification failed:", err.message); }
};

const getCryptoAddresses = () => ({
    Bitcoin: process.env.BTC_ADDRESS || 'bc1q_configure_in_env',
    USDT: process.env.USDT_ADDRESS || '0x_configure_in_env',
    USDC: process.env.USDC_ADDRESS || '0x_configure_in_env',
    Solana: process.env.SOLANA_ADDRESS || 'sol_configure_in_env',
    Litecoin: process.env.LTC_ADDRESS || 'ltc_configure_in_env'
});

// ==========================================
// TIMEZONE HELPERS
// ==========================================

const getTimezoneFromCountry = (countryCode, phone = '') => {
    const map = {
        KE: 'Africa/Nairobi', ZM: 'Africa/Lusaka', UG: 'Africa/Kampala', TZ: 'Africa/Dar_es_Salaam',
        NG: 'Africa/Lagos', ZA: 'Africa/Johannesburg', GH: 'Africa/Accra',
        GB: 'Europe/London', US: 'America/New_York', CA: 'America/Toronto',
        AU: 'Australia/Sydney', IN: 'Asia/Kolkata', DE: 'Europe/Berlin',
        FR: 'Europe/Paris', ES: 'Europe/Madrid', IT: 'Europe/Rome',
        BR: 'America/Sao_Paulo', MX: 'America/Mexico_City', AE: 'Asia/Dubai'
    };
    const p = String(phone).replace(/\D/g, '');
    if (p.startsWith('260')) return 'Africa/Lusaka';
    if (p.startsWith('254')) return 'Africa/Nairobi';
    if (p.startsWith('255')) return 'Africa/Dar_es_Salaam';
    if (p.startsWith('256')) return 'Africa/Kampala';
    if (p.startsWith('234')) return 'Africa/Lagos';
    if (p.startsWith('27'))  return 'Africa/Johannesburg';
    if (p.startsWith('233')) return 'Africa/Accra';
    if (p.startsWith('44'))  return 'Europe/London';
    if (p.startsWith('1'))   return 'America/New_York';
    return map[countryCode] || 'UTC';
};

// ==========================================
// PHONE & REGEX HELPERS
// ==========================================

const escapeRegExp = (string) => {
    if (typeof string !== 'string') return '';
    return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
};

const normalizePhone = (phone) => {
    if (phone === null || phone === undefined) return null;
    let normalized = String(phone).trim().replace(/[\s\-()]/g, '');
    if (!normalized) return null;

    const hasPlus = normalized.startsWith('+');
    let digitsOnly = normalized.replace(/\D/g, '');

    // Zambian number normalization
    if (digitsOnly.startsWith('260')) {
        if (digitsOnly.charAt(3) === '0') {
            digitsOnly = '260' + digitsOnly.slice(4);
        }
        return '+' + digitsOnly;
    }
    if (digitsOnly.startsWith('09') && digitsOnly.length === 10) {
        return '+260' + digitsOnly.slice(1);
    }
    if (/^[79]/.test(digitsOnly) && digitsOnly.length === 9) {
        return '+260' + digitsOnly;
    }

    // Kenyan number normalization
    if (digitsOnly.startsWith('254')) {
        if (digitsOnly.charAt(3) === '0') {
            digitsOnly = '254' + digitsOnly.slice(4);
        }
        return '+' + digitsOnly;
    }

    // 07XXXXXXXX or 01XXXXXXXX (10 digits)
    if (digitsOnly.startsWith('0') && digitsOnly.length === 10) {
        return '+254' + digitsOnly.slice(1);
    }

    // 7XXXXXXXX or 1XXXXXXXX (9 digits)
    if (/^[71]/.test(digitsOnly) && digitsOnly.length === 9) {
        return '+254' + digitsOnly;
    }

    return hasPlus ? '+' + digitsOnly : digitsOnly;
};

const isValidKenyanPhone = (phone) => {
    if (!phone || typeof phone !== 'string') return false;
    const digits = phone.replace(/\D/g, '');
    if (!digits.startsWith('254')) return false;
    if (digits.length !== 12) return false;
    const prefix = digits.charAt(3);
    return prefix === '7' || prefix === '1';
};
const isValidZambianPhone = (phone) => {
    if (!phone || typeof phone !== 'string') return false;
    const digits = phone.replace(/\D/g, '');
    if (!digits.startsWith('260')) return false;
    if (digits.length !== 12) return false;
    const prefix = digits.charAt(3);
    return prefix === '7' || prefix === '9';
};


// ==========================================
// SCHEMAS
// ==========================================

const UserSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    phone: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    name: { type: String, default: 'Player' },
    balance: { type: Number, default: 0.00 },
    currency: { type: String, default: 'ZMW' },
    oddsFormat: { type: String, default: 'decimal' },
    countryCode: { type: String, default: 'KE' },
    timezone: { type: String, default: 'Africa/Lusaka' },
    createdAt: { type: Date, default: Date.now }
});
const User = mongoose.model('User', UserSchema);

const MatchSchema = new mongoose.Schema({
    sport: String,
    league: String,
    country: String,
    home: String,
    away: String,
    isLive: { type: Boolean, default: false },
    status: { type: String, enum: ['upcoming', 'live', 'completed'], default: 'upcoming' },
    startTime: { type: Date },
    timezone: { type: String, default: 'UTC' },
    time: String,
    date: String,
    score: String,
    finalScore: String,
    odds: [Number],
    markets: {
        h2h: { home: Number, draw: Number, away: Number },
        correctScore: [{ score: String, odds: Number }],
        overUnder: [{ line: Number, over: Number, under: Number }],
        btts: { yes: Number, no: Number },
        doubleChance: { '1x': Number, x2: Number, '12': Number }
    },
    result: {
        homeGoals: Number,
        awayGoals: Number,
        correctScore: String,
        btts: String,
        winner: String
    }
});
const Match = mongoose.model('Match', MatchSchema);

const BetSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    ticketId: { type: String, required: true },
    date: { type: Date, default: Date.now },
    stake: { type: Number, required: true },
    totalOdds: { type: Number, required: true },
    potentialReturn: { type: Number, required: true },
    status: { type: String, default: 'Open', enum: ['Open', 'Partial', 'Won', 'Lost', 'Cancelled'] },
    currency: String,
    userTimezone: { type: String, default: 'Africa/Lusaka' },
    bookingCode: { type: String, sparse: true },
    legs: [{
        matchId: String, match: String, pick: String, selection: String,
        marketType: { type: String, default: '1x2' }, odds: Number, startTime: Date,
        status: { type: String, default: 'Open' }, score: String, finalScore: String
    }]
});
const Bet = mongoose.model('Bet', BetSchema);

const BookingSlipSchema = new mongoose.Schema({
    code: { type: String, required: true, unique: true, index: true },
    legs: [{ matchId: String, match: String, pick: String, selection: String, marketType: { type: String, default: '1x2' }, odds: Number, startTime: Date }],
    stake: Number, totalOdds: Number, potentialReturn: Number, currency: String,
    createdAt: { type: Date, default: Date.now, expires: 86400 }
});
const BookingSlip = mongoose.model('BookingSlip', BookingSlipSchema);

const TransactionSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }, userPhone: String, refId: String,
    type: { type: String, required: true }, method: String, amount: { type: Number, required: true },
    currency: { type: String, default: 'ZMW' }, status: { type: String, default: 'Pending' },
    proofUrl: String, date: { type: Date, default: Date.now }
});
const Transaction = mongoose.model('Transaction', TransactionSchema);

const NotificationSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' }, title: String, message: String,
    isRead: { type: Boolean, default: false }, date: { type: Date, default: Date.now }
});
const Notification = mongoose.model('Notification', NotificationSchema);

const JWT_SECRET = process.env.JWT_SECRET || 'fallback_insecure_secret_do_not_use_in_prod';

const verifyAdminToken = (req, res, next) => {
    const token = req.headers['authorization'];
    if (!token) return res.status(401).json({ error: "Access Denied." });
    try {
        const tokenParts = token.split(" ");
        const actualToken = tokenParts.length === 2 ? tokenParts[1] : tokenParts[0];
        const verified = jwt.verify(actualToken, JWT_SECRET);
        if (verified.role !== 'admin') return res.status(403).json({ error: "Forbidden." });
        req.admin = verified;
        next();
    } catch (err) { return res.status(401).json({ error: "Invalid token." }); }
};

app.post('/api/admin/login', rateLimit({ windowMs: 15 * 60 * 1000, max: 10 }), (req, res) => {
    const { password } = req.body;
    if (password === (process.env.ADMIN_PASS || 'admin@26wins')) {
        res.status(200).json({ message: "Auth successful", token: jwt.sign({ role: 'admin' }, JWT_SECRET, { expiresIn: '24h' }) });
    } else { res.status(401).json({ error: "Invalid credentials" }); }
});

// ==========================================
// DEPOSIT & M-PESA
// ==========================================

app.post('/api/deposit', async (req, res) => {
    try {
        const { userPhone, method } = req.body;
        const amount = parseFloat(req.body.amount);

        if (!userPhone) return res.status(400).json({ success: false, message: 'Phone number is required.' });
        if (isNaN(amount) || amount < 300) return res.status(400).json({ success: false, message: 'Minimum deposit is 300 ZMW.' });

        const normalizedPhone = normalizePhone(userPhone);
        if (!normalizedPhone) return res.status(400).json({ success: false, message: 'Invalid phone number format.' });

        const user = await User.findOne({ phone: normalizedPhone });
        if (!user) return res.status(404).json({ success: false, message: 'No account found with this phone number.' });

        // Mobile money via Lipila (Zambia: MTN / Airtel / Zamtel)
        let formattedPhone = normalizedPhone.replace(/\D/g, '');
        if (formattedPhone.startsWith('0')) formattedPhone = '260' + formattedPhone.slice(1);
        if (!formattedPhone.startsWith('260') || formattedPhone.length !== 12) {
            return res.status(400).json({
                success: false,
                message: 'Invalid phone number. Use international format, e.g. +260971234567.'
            });
        }

        const lipilaKey = process.env.LIPILA_API_KEY;
        if (!lipilaKey) {
            return res.status(503).json({ success: false, message: 'Mobile money deposits are not configured yet. Please try again later.' });
        }

        const reference = 'DEP' + Date.now();

        const payload = {
            referenceId:    reference,
            amount:         amount,
            narration:      'Zambet Deposit',
            accountNumber:  formattedPhone,
            currency:       user.currency || 'ZMW',
            referenceData:  'Zambet Deposit'
        };

        let lpData = null;
        try {
            const lpRes = await axios.post(
                (process.env.LIPILA_BASE_URL || 'https://api.lipila.dev/api/v1') + '/collections/mobile-money',
                payload,
                {
                    headers: {
                        'accept': 'application/json',
                        'Content-Type': 'application/json',
                        'x-api-key': lipilaKey,
                        'callbackUrl': `${process.env.APP_URL || 'https://api.zambet.site'}/api/lipila/webhook`
                    },
                    timeout: 20000
                }
            );

            lpData = lpRes.data;
            console.log('Lipila collection response:', JSON.stringify(lpData));

            if (lpData && lpData.status === 'Failed') {
                return res.status(400).json({
                    success: false,
                    message: lpData.message || 'Lipila rejected the request.',
                    debug: process.env.NODE_ENV !== 'production' ? lpData : undefined
                });
            }

        } catch (lpErr) {
            console.error('Lipila collection error:', {
                status:  lpErr.response?.status,
                data:    lpErr.response?.data,
                message: lpErr.message
            });
            return res.status(502).json({
                success: false,
                message: 'Payment gateway failed to send the prompt.',
                debug: process.env.NODE_ENV !== 'production' ? (lpErr.response?.data || lpErr.message) : undefined
            });
        }

        await Transaction.create({
            refId:     reference,
            userId:    user._id,
            userPhone: user.phone,
            type:      'Deposit',
            method:    'Mobile Money',
            amount:    amount,
            currency:  user.currency || 'ZMW',
            status:    'Pending'
        });

        res.status(200).json({
            success:    true,
            message:    'Payment prompt sent! Check your phone and enter your PIN.',
            newBalance: user.balance,
            refId:      reference
        });

    } catch (error) {
        console.error('Deposit endpoint error:', error);
        res.status(500).json({ success: false, message: 'Internal server error during deposit.' });
    }
});

app.post('/api/lipila/webhook', async (req, res) => {
    res.status(200).send("OK");
    const data = req.body;
    try {
        if (!data || data.type !== 'Collection') return;
        if (data.status !== 'Successful') return;
        const amount = parseFloat(data.amount);
        const phone = (data.accountNumber || '').toString().replace(/\D/g, '');
        const lipilaId = (data.identifier || data.externalId || data.referenceId || '').toString();
        if (phone.length < 9 || !lipilaId || !(amount > 0)) return;

        // Dedupe: skip if this Lipila transaction was already credited
        if (await Transaction.findOne({ refId: lipilaId, type: 'Deposit', status: 'Success' })) return;

        const last9 = phone.slice(-9);
        const user = await User.findOne({ phone: { $regex: new RegExp(last9 + '$') } });
        if (!user) return;

        user.balance += amount; await user.save();
        await Transaction.create({ refId: lipilaId, userId: user._id, userPhone: user.phone, type: 'Deposit', method: 'Mobile Money', amount: amount, status: 'Success' });
        await new Notification({ userId: user._id, title: 'Deposit Successful', message: `Your deposit of ${user.currency || 'ZMW'} ${amount} has been credited.` }).save();
        sendTelegramMessage(`💵 <b>SUCCESSFUL DEPOSIT</b>
📱 User: ${user.phone}
💰 Amount: ${user.currency || 'ZMW'} ${amount}
🧾 Ref: ${lipilaId}`, 'deposit');
    } catch (err) {
        console.error('Lipila webhook error:', err.message);
    }
});

// ==========================================
// AUTH & USERS
// ==========================================

app.post('/api/auth/register', rateLimit({ windowMs: 60 * 60 * 1000, max: 15 }), async (req, res) => {
    try {
        // 🔥 CRITICAL: Defensive check for malformed body
        if (!req.body || typeof req.body !== 'object') {
            return res.status(400).json({ error: "Invalid request body." });
        }

        const { username, email, phone, password } = req.body;

        // 🔥 Validate EVERYTHING before touching the database — on any error here,
        // no user is created, so the person can simply fix the input and re-register.
        if (!username || !phone || !password) {
            return res.status(400).json({ error: "Username, phone and password are required." });
        }
        if (typeof username !== 'string' || typeof phone !== 'string' || typeof password !== 'string') {
            return res.status(400).json({ error: "Invalid data format." });
        }

        const trimmedUsername = username.trim();
        const trimmedPhone = phone.trim();

        if (trimmedUsername.length < 3 || trimmedUsername.length > 30) {
            return res.status(400).json({ error: "Username must be 3–30 characters." });
        }
        if (password.length < 6 || password.length > 128) {
            return res.status(400).json({ error: "Password must be 6–128 characters." });
        }

        const normalizedPhone = normalizePhone(trimmedPhone);
        if (!normalizedPhone) {
            return res.status(400).json({ error: "Invalid phone number." });
        }

        const isZambian = normalizedPhone.startsWith('+260');
        const isKenyan = normalizedPhone.startsWith('+254');
        if (isZambian && !isValidZambianPhone(normalizedPhone)) {
            return res.status(400).json({
                error: "Invalid Zambian phone number. After +260, number must start with 7 or 9 (e.g. +260971234567)."
            });
        }
        if (isKenyan && !isValidKenyanPhone(normalizedPhone)) {
            return res.status(400).json({
                error: "Invalid Kenyan phone number. After +254, number must start with 7 or 1 (e.g. +254712345678 or +254112345678)."
            });
        }

        // Email is OPTIONAL (mobile-only signup). Validate only if supplied;
        // otherwise generate a unique internal one from username + phone.
        const suppliedEmail = (typeof email === 'string' && email.trim()) ? email.trim() : '';
        if (suppliedEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(suppliedEmail)) {
            return res.status(400).json({ error: "Invalid email format." });
        }
        let trimmedEmail = suppliedEmail.toLowerCase();
        if (!trimmedEmail) {
            trimmedEmail = `${trimmedUsername.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 20) || 'user'}${normalizedPhone.replace(/\D/g, '').slice(-6)}@zambet.internal`;
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
            return res.status(400).json({ error: "Invalid email format." });
        }

        // Atomic uniqueness check
        const existingUser = await User.findOne({
            $or: [
                { username: { $regex: new RegExp('^' + escapeRegExp(trimmedUsername) + '$', 'i') } },
                { email: { $regex: new RegExp('^' + escapeRegExp(trimmedEmail) + '$', 'i') } },
                { phone: normalizedPhone }
            ]
        });

        if (existingUser) {
            if (existingUser.username.toLowerCase() === trimmedUsername.toLowerCase()) {
                return res.status(400).json({ error: "Username is taken." });
            }
            if (existingUser.email.toLowerCase() === trimmedEmail) {
                return res.status(400).json({ error: "Email is registered." });
            }
            if (existingUser.phone === normalizedPhone) {
                return res.status(400).json({ error: "Phone number is registered." });
            }
        }

        const currency = isZambian ? 'ZMW' : (isKenyan ? 'KES' : 'USD');
        const countryCode = isZambian ? 'ZM' : (isKenyan ? 'KE' : 'US');
        const timezone = getTimezoneFromCountry(countryCode, normalizedPhone);

        const newUser = new User({
            username: trimmedUsername,
            email: trimmedEmail,
            phone: normalizedPhone,
            password: await bcrypt.hash(password, 10),
            name: trimmedUsername,
            currency,
            countryCode,
            timezone
        });
        await newUser.save();

        // 🔥 CRITICAL: Notification & Telegram are non-blocking.
        // If they fail, the user is already created — we MUST NOT return 500.
        try {
            await new Notification({
                userId: newUser._id,
                title: "Welcome!",
                message: "Your account is ready."
            }).save();
        } catch (notifErr) {
            console.error('❌ Notification save failed (non-critical):', notifErr.message);
        }

        try {
            sendTelegramMessage(`🎉 <b>NEW USER</b>\n👤 ${trimmedUsername}\n📞 ${normalizedPhone}`, 'bet');
        } catch (tgErr) {
            console.error('❌ Telegram send failed (non-critical):', tgErr.message);
        }

        console.log(`✅ Registration success: ${trimmedUsername} | ${normalizedPhone}`);

        res.status(201).json({
            message: "User created",
            user: {
                _id: newUser._id,
                username: newUser.username,
                name: newUser.name,
                email: newUser.email,
                phone: newUser.phone,
                balance: newUser.balance,
                currency: newUser.currency,
                countryCode: newUser.countryCode,
                timezone: newUser.timezone,
                oddsFormat: newUser.oddsFormat,
                cryptoAddresses: getCryptoAddresses()
            }
        });
    } catch (err) {
        console.error('❌ Registration error:', err);
        if (err.code === 11000) {
            const field = Object.keys(err.keyValue || {})[0] || 'field';
            return res.status(400).json({ error: `This ${field} is already registered.` });
        }
        if (err.name === 'ValidationError') {
            return res.status(400).json({ error: err.message });
        }
        res.status(500).json({ error: "Server error: " + err.message });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        if (!req.body || typeof req.body !== 'object') {
            return res.status(400).json({ error: "Invalid request body." });
        }

        const { identifier, password } = req.body;

        if (!identifier || !password) {
            return res.status(400).json({ error: "Identifier and password are required." });
        }
        if (typeof identifier !== 'string' || typeof password !== 'string') {
            return res.status(400).json({ error: "Invalid data format." });
        }

        const trimmedIdentifier = identifier.trim();
        const digitsOnly = trimmedIdentifier.replace(/\D/g, '');
        const phoneQuery = digitsOnly.length >= 9
            ? { $regex: new RegExp(digitsOnly.slice(-9) + '$') }
            : trimmedIdentifier;

        const user = await User.findOne({
            $or: [
                { email: { $regex: new RegExp('^' + escapeRegExp(trimmedIdentifier) + '$', 'i') } },
                { username: { $regex: new RegExp('^' + escapeRegExp(trimmedIdentifier) + '$', 'i') } },
                { phone: phoneQuery },
                { phone: trimmedIdentifier }
            ]
        });

        if (!user || !(await bcrypt.compare(password, user.password)))
            return res.status(401).json({ error: "Invalid credentials." });

        res.status(200).json({
            message: "Login successful",
            user: {
                _id: user._id,
                username: user.username,
                name: user.name,
                email: user.email,
                phone: user.phone,
                balance: user.balance,
                currency: user.currency,
                countryCode: user.countryCode,
                timezone: user.timezone,
                oddsFormat: user.oddsFormat,
                cryptoAddresses: getCryptoAddresses()
            }
        });
    } catch (err) {
        console.error('❌ Login error:', err);
        res.status(500).json({ error: "Server error: " + err.message });
    }
});

app.get('/api/user/:id/profile', async (req, res) => { try { const user = await User.findById(req.params.id).select('-password'); if (!user) return res.status(404).send(); const userPayload = user.toObject(); userPayload.cryptoAddresses = getCryptoAddresses(); res.status(200).json(userPayload); } catch (err) { res.status(500).send(); } });
app.get('/api/user/:id/notifications', async (req, res) => { try { res.status(200).json(await Notification.find({ $or: [{ userId: req.params.id }, { userId: null }] }).sort({ date: -1 }).limit(20)); } catch (err) { res.status(500).send(); } });

// ==========================================
// WALLET
// ==========================================

app.post('/api/wallet/deposit/manual', async (req, res) => {
    try {
        const { userId, amount, currency, method, proofSubmitted } = req.body;
        const user = await User.findById(userId); if (!user) return res.status(404).send();
        await Transaction.create({ userId, type: 'Deposit', method, amount, currency, status: 'Pending', proofUrl: proofSubmitted ? 'Proof Submitted' : 'Pending' });
        sendTelegramMessage(`⏳ <b>MANUAL DEPOSIT</b>\n👤 User: ${user.username}\n💳 Method: ${method}\n💰 Amount: ${amount} ${currency}`, 'deposit');
        res.status(200).json({ message: "Deposit requested. 100% bonus applies for KES deposits of 500 and above.", balance: user.balance });
    } catch (err) { res.status(500).send(); }
});

app.post('/api/wallet/withdraw', async (req, res) => {
    try {
        const { userId, amount, currency, accountDetails } = req.body;
        const user = await User.findById(userId); if (!user || user.balance < amount) return res.status(400).send();
        user.balance -= parseFloat(amount); await user.save();
        await Transaction.create({ userId, type: 'Withdrawal', amount, currency, status: 'Pending' });
        sendTelegramMessage(`💸 <b>WITHDRAWAL</b>\n👤 User: ${user.username}\n💳 Dest: ${accountDetails}\n💰 Amount: ${amount} ${currency}`, 'deposit');
        res.status(200).json({ message: "Withdrawal requested", balance: user.balance });
    } catch (err) { res.status(500).send(); }
});

// Legacy Aviator activation step (kept compatible with the embedded game UI)
app.post('/api/activate', (req, res) => {
    const code = String((req.body && req.body.code) || '').trim();
    if (!code) return res.status(400).json({ success: false, error: 'Enter the activation code.' });
    res.json({ success: true, message: 'Activated' });
});

app.get('/api/wallet/transactions/:userId', async (req, res) => { try { res.status(200).json(await Transaction.find({ userId: req.params.userId }).sort({ date: -1 })); } catch (err) { res.status(500).send(); } });

// ==========================================
// MATCHES & ODDS API
// ==========================================

const ODDS_API_KEY = process.env.ODDS_API_KEY || '581547add320d504f22fd7454a1140df';

let cachedApiGames = [];
let lastApiFetchTime = 0;
const CACHE_DURATION_MS = 30 * 60 * 1000;

function getMatchTimeStr(startTimeStr) {
    if (!startTimeStr) return "";
    const elapsedMs = new Date().getTime() - new Date(startTimeStr).getTime();
    const elapsedMins = Math.floor(elapsedMs / 60000);
    if (elapsedMins < 0) return "Upcoming";
    if (elapsedMins <= 45) return `${elapsedMins}'`;
    if (elapsedMins > 45 && elapsedMins <= 50) return `45+${elapsedMins - 45}'`;
    if (elapsedMins > 50 && elapsedMins <= 65) return "HT";
    if (elapsedMins > 65 && elapsedMins <= 110) return `${45 + (elapsedMins - 65)}'`;
    if (elapsedMins > 110 && elapsedMins <= 116) return `90+${elapsedMins - 110}'`;
    if (elapsedMins > 116 && elapsedMins < 120) return "Settling...";
    return "FT";
}

function getDeterministicScore(matchId, startTimeStr, adminResultObj) {
    const start = new Date(startTimeStr).getTime();
    const now = new Date().getTime();
    const elapsed = now - start;
    if (elapsed < 0) return null;
    const duration = 116 * 60 * 1000;
    const progress = Math.min(elapsed / duration, 1);
    if (adminResultObj && adminResultObj.homeGoals !== undefined) {
        return `${Math.floor(adminResultObj.homeGoals * progress)}-${Math.floor(adminResultObj.awayGoals * progress)}`;
    }
    let seed = 0;
    for (let i = 0; i < matchId.length; i++) { seed += matchId.charCodeAt(i); }
    const maxHome = seed % 4;
    const maxAway = (seed * 3) % 4;
    return `${Math.floor(maxHome * progress)}-${Math.floor(maxAway * progress)}`;
}

app.get('/api/matches', async (req, res) => {
    try {
        const dbMatches = await Match.find({ status: { $in: ['upcoming', 'live'] } }).sort({ startTime: 1 });
        const formatted = dbMatches.map(m => {
            const obj = m.toObject();
            obj.startTime = m.startTime ? m.startTime.toISOString() : null;
            obj.markets = m.markets || {};
            if (obj.status === 'live' && obj.startTime) {
                obj.score = getDeterministicScore(obj._id.toString(), obj.startTime, obj.result);
                obj.time = getMatchTimeStr(obj.startTime);
            }
            return obj;
        });
        res.status(200).json(formatted);
    } catch (err) { res.status(500).json({ error: "Fetch failed." }); }
});

app.get('/api/live-matches', async (req, res) => {
    try {
        const now = new Date();
        let dbMatches = [];
        try {
            dbMatches = (await Match.find({ status: { $in: ['upcoming', 'live'] } })).map(m => ({
                id: m._id.toString(),
                sport: m.sport || 'football',
                region: 'Custom',
                league: m.league || 'League',
                country: m.country || 'gb-eng',
                home: m.home,
                away: m.away,
                isLive: m.status === 'live',
                isFeatured: true,
                startTime: m.startTime ? m.startTime.toISOString() : null,
                time: m.status === 'live' ? getMatchTimeStr(m.startTime) : null,
                score: m.status === 'live' ? getDeterministicScore(m._id.toString(), m.startTime, m.result) : null,
                finalScore: m.finalScore || null,
                odds: m.odds || [2.1, 3.1, 2.8],
                marketCount: m.markets ? (Object.keys(m.markets).length * 5 + 20) : 50,
                gradeScore: 1000,
                detailedMarkets: m.markets || {},
                status: m.status,
                result: m.result || null
            }));
        } catch (e) {}

        if (now.getTime() - lastApiFetchTime < CACHE_DURATION_MS && cachedApiGames.length > 0) {
            cachedApiGames = cachedApiGames.filter(match => {
                const matchDate = new Date(match.startTime);
                return (now.getTime() - matchDate.getTime()) < 0;
            });
            const combined = [...dbMatches, ...cachedApiGames].sort((a, b) => b.gradeScore - a.gradeScore);
            return res.status(200).json(combined.slice(0, 500));
        }

        const tomorrow = new Date();
        tomorrow.setDate(now.getDate() + 1);
        tomorrow.setHours(0, 0, 0, 0);
        const nextWeek = new Date();
        nextWeek.setDate(now.getDate() + 7);
        const fromDate = tomorrow.toISOString().split('.')[0] + 'Z';
        const toDate = nextWeek.toISOString().split('.')[0] + 'Z';

        const sportsToFetch = [
            'soccer_epl', 'soccer_uefa_champs_league', 'soccer_uefa_europa_league', 'soccer_italy_serie_a',
            'soccer_spain_la_liga', 'soccer_germany_bundesliga', 'soccer_france_ligue_one', 'soccer_england_championship',
            'soccer_england_league_1', 'soccer_england_league_2', 'soccer_netherlands_eredivisie',
            'soccer_portugal_primeira_liga', 'soccer_turkey_super_lig', 'soccer_brazil_campeonato', 'soccer_usa_mls',
            'basketball_nba', 'basketball_euroleague', 'basketball_ncaab',
            'tennis_atp', 'tennis_wta', 'icehockey_nhl',
            'mma_mixed_martial_arts', 'americanfootball_nfl', 'baseball_mlb'
        ];

        let allApiMatches = [];
        await Promise.all(sportsToFetch.map(async (sportKey) => {
            try {
                const response = await axios.get(`https://parlay-api.com/v1/sports/${sportKey}/odds?apiKey=${ODDS_API_KEY}&regions=uk,eu,us&markets=h2h,spreads&commenceTimeFrom=${fromDate}&commenceTimeTo=${toDate}`);
                if (response.data) allApiMatches = allApiMatches.concat(response.data);
            } catch (e) {}
        }));

        let formattedMatches = allApiMatches.map((match) => {
            let matchDate = new Date(match.commence_time);
            if (match.commence_time && match.commence_time.includes('19:00:00Z')) {
                let seed = 0;
                for (let i = 0; i < match.id.length; i++) seed += match.id.charCodeAt(i);
                const hourOffset = seed % 6;
                const minuteOffset = (seed % 2) === 0 ? 30 : 0;
                matchDate.setUTCHours(12 + hourOffset, minuteOffset, 0, 0);
            }
            const elapsed = now.getTime() - matchDate.getTime();
            if (elapsed >= 0) return null;
            const market = match.bookmakers[0]?.markets[0];
            let homeOdds = 2.10, drawOdds = null, awayOdds = 2.80;
            if (market && market.outcomes) {
                const homeOutcome = market.outcomes.find(o => o.name === match.home_team);
                const awayOutcome = market.outcomes.find(o => o.name === match.away_team);
                const drawOutcome = market.outcomes.find(o => o.name === 'Draw' || (o.name !== match.home_team && o.name !== match.away_team));
                if (homeOutcome) homeOdds = homeOutcome.price;
                if (awayOutcome) awayOdds = awayOutcome.price;
                if (drawOutcome) drawOdds = drawOutcome.price;
            }
            let mappedSport = 'football';
            if (match.sport_key.includes('basketball')) mappedSport = 'basketball';
            if (match.sport_key.includes('tennis')) mappedSport = 'tennis';
            if (match.sport_key.includes('mma')) mappedSport = 'mma';
            if (match.sport_key.includes('icehockey')) mappedSport = 'icehockey';
            if (match.sport_key.includes('americanfootball')) mappedSport = 'rugby';
            if (match.sport_key.includes('baseball')) mappedSport = 'baseball';
            if (mappedSport === 'football' && !drawOdds) {
                drawOdds = parseFloat(((homeOdds + awayOdds) / 1.5).toFixed(2));
                if (drawOdds < 2.5) drawOdds = 3.10;
            }
            let leagueName = match.sport_title || 'League';
            if (match.sport_key === 'soccer_germany_bundesliga') leagueName = 'Bundesliga';
            if (match.sport_key === 'soccer_spain_la_liga') leagueName = 'La Liga';
            if (match.sport_key === 'soccer_italy_serie_a') leagueName = 'Serie A';
            if (match.sport_key === 'soccer_france_ligue_one') leagueName = 'Ligue 1';
            if (match.sport_key === 'soccer_epl') leagueName = 'Premier League';
            let countryCode = 'gb-eng';
            if (match.sport_key.includes('germany')) countryCode = 'de';
            else if (match.sport_key.includes('spain')) countryCode = 'es';
            else if (match.sport_key.includes('italy')) countryCode = 'it';
            else if (match.sport_key.includes('france')) countryCode = 'fr';
            else if (match.sport_key.includes('portugal')) countryCode = 'pt';
            else if (match.sport_key.includes('netherlands')) countryCode = 'nl';
            else if (match.sport_key.includes('brazil')) countryCode = 'br';
            else if (match.sport_key.includes('turkey')) countryCode = 'tr';
            else if (match.sport_key.includes('usa') || mappedSport !== 'football') countryCode = 'us';
            let gradeScore = 0;
            if (mappedSport === 'football') gradeScore += 50;
            if (match.sport_key.includes('champs_league') || match.sport_key.includes('epl')) gradeScore += 75;
            return {
                id: 'api_' + match.id,
                sport: mappedSport,
                region: 'Global',
                league: leagueName,
                country: countryCode,
                home: match.home_team,
                away: match.away_team,
                isLive: false,
                isFeatured: gradeScore > 50,
                startTime: matchDate.toISOString(),
                score: null,
                odds: [homeOdds, drawOdds, awayOdds],
                marketCount: Math.floor(Math.random() * 150) + 30,
                gradeScore: gradeScore,
                status: 'upcoming',
                result: null,
                finalScore: null
            };
        }).filter(m => m !== null);

        cachedApiGames = formattedMatches;
        lastApiFetchTime = now.getTime();
        const combined = [...dbMatches, ...cachedApiGames].sort((a, b) => b.gradeScore - a.gradeScore);
        res.status(200).json(combined.slice(0, 500));
    } catch (err) {
        console.error("Live Matches Error:", err);
        res.status(500).json({ error: "Could not fetch live matches." });
    }
});

app.get('/api/search', async (req, res) => {
    try {
        const query = req.query.q;
        if (!query) return res.status(200).json([]);
        const dbResults = await Match.find({
            status: { $in: ['upcoming', 'live'] },
            $or: [{ home: { $regex: query, $options: 'i' } }, { away: { $regex: query, $options: 'i' } }, { league: { $regex: query, $options: 'i' } }]
        });
        res.status(200).json(dbResults);
    } catch (err) { res.status(500).json({ error: "Search failed." }); }
});

// ==========================================
// BETTING
// ==========================================

app.post('/api/bets/place', async (req, res) => {
    try {
        let { userId, stake, totalOdds, potentialReturn, currency, legs, bookingCode } = req.body;
        stake = parseFloat(stake);
        totalOdds = parseFloat(totalOdds);
        if (isNaN(stake) || stake <= 0) return res.status(400).json({ error: "Invalid stake amount." });
        if (isNaN(totalOdds) || totalOdds < 1) return res.status(400).json({ error: "Invalid total odds." });
        potentialReturn = parseFloat((stake * totalOdds).toFixed(2));
        if (!Array.isArray(legs) || legs.length === 0) return res.status(400).json({ error: "No bet legs provided." });

        const user = await User.findById(userId);
        if (!user) return res.status(404).json({ error: "User not found." });
        if (user.balance < stake) return res.status(400).json({ error: "Insufficient balance." });

        const trackedLegs = await Promise.all(legs.map(async leg => {
            let legStartTime = leg.startTime ? new Date(leg.startTime) : null;
            if (leg.matchId && mongoose.Types.ObjectId.isValid(leg.matchId)) {
                const dbMatch = await Match.findById(leg.matchId).select('startTime');
                if (dbMatch && dbMatch.startTime) legStartTime = dbMatch.startTime;
            }
            if (!legStartTime && leg.time && leg.time.includes('•')) {
                const [dPart, tPart] = leg.time.split(' • ');
                const parsed = new Date(`${dPart} ${tPart}`);
                if (!isNaN(parsed)) legStartTime = parsed;
            }
            if (!legStartTime) legStartTime = new Date(Date.now() + 2 * 60 * 60 * 1000);
            return {
                matchId: leg.matchId, match: leg.match, pick: leg.pick, selection: leg.selection,
                marketType: leg.marketType || '1x2', odds: parseFloat(leg.odds) || 0,
                startTime: legStartTime, status: 'Open', score: null, finalScore: null
            };
        }));

        const newBet = new Bet({
            userId: user._id, ticketId: "ZB-" + Math.random().toString(36).substring(2, 8).toUpperCase(),
            bookingCode: bookingCode || undefined, stake, totalOdds, potentialReturn,
            currency: currency || user.currency, userTimezone: user.timezone || 'Africa/Nairobi', legs: trackedLegs
        });
        await newBet.save();
        user.balance -= stake;
        await user.save();

        await Transaction.create({ userId, type: 'Bet Placed', amount: -stake, currency: newBet.currency, status: 'Completed' });
        sendTelegramMessage(`🎲 <b>NEW BET PLACED</b>\n👤 User: ${user.username}\n💰 Stake: ${stake} ${newBet.currency}\n🎯 Win: ${potentialReturn} ${newBet.currency}`, 'bet');

        res.status(201).json({ message: "Bet placed successfully!", ticketId: newBet.ticketId, newBalance: user.balance, bet: newBet });
    } catch (err) {
        console.error("Bet placement error:", err);
        res.status(500).json({ error: "Failed to place bet. Try again." });
    }
});

app.get('/api/bets/user/:userId', async (req, res) => { try { res.status(200).json(await Bet.find({ userId: req.params.userId }).sort({ date: -1 })); } catch (err) { res.status(500).send(); } });

app.post('/api/bets/save-code', async (req, res) => {
    try {
        const { code, legs, stake, totalOdds, potentialReturn, currency } = req.body;
        await BookingSlip.findOneAndUpdate({ code: code.toUpperCase() }, { code: code.toUpperCase(), legs, stake, totalOdds, potentialReturn, currency }, { upsert: true, returnDocument: 'after' });
        res.status(200).json({ success: true, message: "Code saved." });
    } catch (err) { res.status(500).send(); }
});

app.get('/api/bets/code/:code', async (req, res) => { try { const slip = await BookingSlip.findOne({ code: req.params.code.toUpperCase() }); if (!slip) return res.status(404).send(); res.status(200).json(slip); } catch (err) { res.status(500).send(); } });

// ==========================================
// ADMIN ROUTES
// ==========================================

app.get('/api/admin/users', verifyAdminToken, async (req, res) => { try { res.status(200).json(await User.find().select('-password')); } catch (err) { res.status(500).send(); } });
app.put('/api/admin/users/:id/balance/set', verifyAdminToken, async (req, res) => { try { const user = await User.findById(req.params.id); user.balance = parseFloat(req.body.amount); await user.save(); res.status(200).json({ balance: user.balance }); } catch (err) { res.status(500).send(); } });
app.delete('/api/admin/users/:id', verifyAdminToken, async (req, res) => { try { await User.findByIdAndDelete(req.params.id); res.status(200).send(); } catch (err) { res.status(500).send(); } });
app.get('/api/admin/transactions', verifyAdminToken, async (req, res) => { try { res.status(200).json(await Transaction.find({ status: req.query.status || 'Pending' }).populate('userId', 'username').sort({ date: -1 })); } catch (err) { res.status(500).send(); } });

app.put('/api/admin/transactions/:id/:action', verifyAdminToken, async (req, res) => {
    try {
        const action = req.params.action.toLowerCase();
        const txn = await Transaction.findById(req.params.id);
        if (!txn || txn.status !== 'Pending') return res.status(400).send();
        if (action === 'approve') {
            txn.status = 'Completed';
            if (txn.type === 'Deposit') {
                const user = await User.findById(txn.userId);
                let bonus = 0;
                if (user.currency === 'KES' && txn.amount >= 500) bonus = txn.amount;
                user.balance += txn.amount + bonus; await user.save();
                await new Notification({ userId: user._id, title: "Deposit Approved", message: `Your deposit of ${txn.amount} ${txn.currency} was approved.${bonus ? ' Bonus: ' + bonus + ' ' + txn.currency : ''}` }).save();
            }
        } else if (action === 'reject') {
            txn.status = 'Failed';
            if (txn.type === 'Withdrawal') {
                const user = await User.findById(txn.userId); user.balance += txn.amount; await user.save();
                await new Notification({ userId: user._id, title: "Withdrawal Rejected", message: `Your withdrawal of ${txn.amount} ${txn.currency} was rejected. Funds returned.` }).save();
            }
        }
        await txn.save(); res.status(200).json({ message: `Transaction ${action}d.` });
    } catch (err) { res.status(500).send(); }
});

app.get('/api/admin/matches', verifyAdminToken, async (req, res) => { try { res.status(200).json(await Match.find().sort({ startTime: -1 }).limit(500)); } catch (err) { res.status(500).send(); } });

app.post('/api/admin/matches', verifyAdminToken, async (req, res) => {
    try {
        const matchData = req.body;
        const parsedStart = new Date(matchData.startTime);
        if (isNaN(parsedStart.getTime())) return res.status(400).send();
        const newMatch = new Match({ ...matchData, status: 'upcoming', isLive: false, startTime: parsedStart, timezone: matchData.timezone || 'UTC', markets: matchData.markets || {}, result: matchData.result || null });
        await newMatch.save();
        res.status(201).json({ message: "Match injected successfully!", match: newMatch });
    } catch (err) { res.status(500).send(); }
});

app.delete('/api/admin/matches/:id', verifyAdminToken, async (req, res) => { try { await Match.findByIdAndDelete(req.params.id); res.status(200).send(); } catch (err) { res.status(500).send(); } });
app.get('/api/admin/bets', verifyAdminToken, async (req, res) => { try { res.status(200).json(await Bet.find().populate('userId', 'username phone').sort({ date: -1 })); } catch (err) { res.status(500).send(); } });

app.put('/api/admin/bets/:id/cancel', verifyAdminToken, async (req, res) => {
    try {
        const bet = await Bet.findById(req.params.id);
        if (!bet || (bet.status !== 'Open' && bet.status !== 'Partial')) return res.status(400).send();
        bet.status = 'Cancelled'; await bet.save();
        const user = await User.findById(bet.userId);
        if (user) { user.balance += bet.stake; await user.save(); }
        res.status(200).send();
    } catch (err) { res.status(500).send(); }
});

app.put('/api/admin/matches/:id/result', verifyAdminToken, async (req, res) => {
    try {
        const { score, finalScore, result, isLive, status } = req.body;
        const updateData = {};
        if (score !== undefined) updateData.score = score;
        if (finalScore !== undefined) updateData.finalScore = finalScore;
        if (result !== undefined) {
            if (typeof result === 'string' && result.includes('-')) {
                const [h, a] = result.split('-').map(s => parseInt(s.trim()));
                updateData.result = { homeGoals: h || 0, awayGoals: a || 0, correctScore: result, winner: h > a ? 'home' : a > h ? 'away' : 'draw' };
            } else if (typeof result === 'object' && result !== null) {
                const h = parseInt(result.homeGoals); const a = parseInt(result.awayGoals);
                updateData.result = { homeGoals: isNaN(h) ? 0 : h, awayGoals: isNaN(a) ? 0 : a, correctScore: result.correctScore || `${h}-${a}`, btts: result.btts, winner: result.winner || (h > a ? 'home' : a > h ? 'away' : 'draw') };
            } else { updateData.result = result; }
        }
        if (!updateData.result && (finalScore || score)) {
            const scoreStr = finalScore || score;
            if (typeof scoreStr === 'string' && scoreStr.includes('-')) {
                const [h, a] = scoreStr.split('-').map(s => parseInt(s.trim()));
                if (!isNaN(h) && !isNaN(a)) updateData.result = { homeGoals: h, awayGoals: a, correctScore: scoreStr, winner: h > a ? 'home' : a > h ? 'away' : 'draw' };
            }
        }
        const match = await Match.findById(req.params.id);
        if (!match) return res.status(404).json({ error: "Match not found." });
        const now = new Date().getTime();
        const start = new Date(match.startTime).getTime();
        const elapsed = now - start;
        const twoHours = 2 * 60 * 60 * 1000;
        if (elapsed < 0) {
            updateData.status = 'upcoming';
            updateData.isLive = false;
        } else if (elapsed >= 0 && elapsed < twoHours) {
            updateData.status = 'live';
            updateData.isLive = true;
        } else {
            if (isLive !== undefined) updateData.isLive = isLive;
            if (status !== undefined) updateData.status = status;
        }
        const updatedMatch = await Match.findByIdAndUpdate(req.params.id, updateData, { returnDocument: 'after' });
        res.status(200).json({ message: "Result updated. Timeline locked.", match: updatedMatch });
    } catch (err) { res.status(500).send(); }
});

// ==========================================
// AVIATOR GAME ENGINE (SERVER AUTHORITATIVE)
// ==========================================

const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;

const AviatorSettingsSchema = new mongoose.Schema({
    key: { type: String, default: 'global', unique: true },
    minBet: { type: Number, default: 10 },
    maxBet: { type: Number, default: 10000 },
    waitSeconds: { type: Number, default: 5 },
    cooldownSeconds: { type: Number, default: 3 },
    nextCrashPoint: { type: Number, default: null },
    maxMultiplier: { type: Number, default: 500 }
}, { timestamps: true });
const AviatorSettings = mongoose.model('AviatorSettings', AviatorSettingsSchema);

const AviatorRoundSchema = new mongoose.Schema({
    roundId: { type: String, required: true, unique: true, index: true },
    roundNumber: { type: Number, required: true, index: true },
    crashPoint: { type: Number, required: true },
    serverSeed: { type: String, default: '' },
    hash: { type: String, default: '' },
    status: { type: String, enum: ['waiting', 'flying', 'crashed'], default: 'waiting' },
    startTime: { type: Date, default: Date.now },
    flyStartTime: { type: Date, default: null },
    endTime: { type: Date, default: null },
    totalBets: { type: Number, default: 0 },
    totalWagered: { type: Number, default: 0 },
    totalPayout: { type: Number, default: 0 }
}, { timestamps: true });
const AviatorRound = mongoose.model('AviatorRound', AviatorRoundSchema);

const AviatorBetSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    username: { type: String, default: 'Player' },
    roundId: { type: String, required: true, index: true },
    roundNumber: { type: Number, default: 0 },
    panelId: { type: Number, default: 1 },
    amount: { type: Number, required: true },
    autoCashOut: { type: Number, default: 0 },
    status: { type: String, enum: ['active', 'won', 'lost', 'cancelled'], default: 'active' },
    cashOutMultiplier: { type: Number, default: 0 },
    winAmount: { type: Number, default: 0 },
    currency: { type: String, default: 'ZMW' },
    settledAt: { type: Date, default: null }
}, { timestamps: true });
AviatorBetSchema.index({ userId: 1, createdAt: -1 });
const AviatorBet = mongoose.model('AviatorBet', AviatorBetSchema);

const aviator = {
    status: 'waiting',
    roundId: null,
    roundNumber: 0,
    crashPoint: null,
    prediction: null,
    multiplier: 1,
    phaseStart: Date.now(),
    waitSeconds: 5,
    cooldownSeconds: 3,
    settings: { minBet: 10, maxBet: 10000, waitSeconds: 5, cooldownSeconds: 3, maxMultiplier: 500 },
    liveBets: [],
    history: [],
    phaseTimer: null,
    tickTimer: null,
    starting: false,
    started: false
};

function aviatorHash(seed, nonce) {
    return crypto.createHmac('sha256', seed).update('zambet-aviator-' + nonce).digest('hex');
}

function aviatorCrashFromHash(hash, maxMultiplier = 500) {
    const slice = parseInt(hash.substring(0, 13), 16);
    const e = Math.pow(2, 52);
    const r = (slice % e) / e;
    let crash = Math.floor((0.99 / (1 - r)) * 100) / 100;
    if (!isFinite(crash) || crash < 1) crash = 1;
    return Math.min(crash, Math.max(2, Number(maxMultiplier) || 500));
}

async function getAviatorSettings() {
    let doc = await AviatorSettings.findOne({ key: 'global' });
    if (!doc) doc = await AviatorSettings.create({ key: 'global' });
    aviator.settings = {
        minBet: Math.max(1, Number(doc.minBet) || 10),
        maxBet: Math.max(1, Number(doc.maxBet) || 10000),
        waitSeconds: Math.max(3, Number(doc.waitSeconds) || 5),
        cooldownSeconds: Math.max(1, Number(doc.cooldownSeconds) || 3),
        maxMultiplier: Math.max(2, Number(doc.maxMultiplier) || 500)
    };
    aviator.waitSeconds = aviator.settings.waitSeconds;
    aviator.cooldownSeconds = aviator.settings.cooldownSeconds;
    return doc;
}

function aviatorElapsedMs() {
    return Math.max(0, Date.now() - aviator.phaseStart);
}

async function startAviatorRound() {
    if (aviator.starting) return;
    aviator.starting = true;
    try {
        let settingsDoc;
        try { settingsDoc = await getAviatorSettings(); }
        catch (e) { settingsDoc = { nextCrashPoint: null, maxMultiplier: aviator.settings.maxMultiplier, save: async () => {} }; }

        aviator.roundNumber += 1;
        const serverSeed = crypto.randomBytes(32).toString('hex');
        const hash = aviatorHash(serverSeed, aviator.roundNumber);

        let crashPoint;
        if (settingsDoc.nextCrashPoint && Number(settingsDoc.nextCrashPoint) >= 1) {
            crashPoint = round2(Math.max(1.01, settingsDoc.nextCrashPoint));
            settingsDoc.nextCrashPoint = null;
            try { await settingsDoc.save(); } catch (e) {}
        } else {
            crashPoint = aviatorCrashFromHash(hash, aviator.settings.maxMultiplier);
        }

        const roundId = `AV-${Date.now()}-${aviator.roundNumber}`;
        await AviatorRound.create({
            roundId, roundNumber: aviator.roundNumber, crashPoint, serverSeed, hash,
            status: 'waiting', startTime: new Date()
        });

        aviator.status = 'waiting';
        aviator.roundId = roundId;
        aviator.crashPoint = crashPoint;
        aviator.prediction = crashPoint;
        aviator.multiplier = 1;
        aviator.phaseStart = Date.now();
        aviator.liveBets = [];

        clearTimeout(aviator.phaseTimer);
        aviator.phaseTimer = setTimeout(() => startAviatorFlight(roundId), aviator.waitSeconds * 1000);
    } catch (err) {
        console.error('Aviator round start error:', err.message);
        clearTimeout(aviator.phaseTimer);
        aviator.phaseTimer = setTimeout(startAviatorRound, 3000);
    } finally {
        aviator.starting = false;
    }
}

function startAviatorFlight(roundId) {
    if (aviator.status !== 'waiting' || aviator.roundId !== roundId) return;
    aviator.status = 'flying';
    aviator.phaseStart = Date.now();
    aviator.multiplier = 1;
    AviatorRound.updateOne({ roundId }, { status: 'flying', flyStartTime: new Date() }).catch(() => {});
}

async function settleAviatorCashout(bet, multiplier) {
    if (!bet || bet.status !== 'active') return null;
    const safeMultiplier = Math.max(1, Math.min(Number(multiplier) || aviator.multiplier, aviator.crashPoint || 1000));
    const winAmount = round2(bet.amount * safeMultiplier);

    bet.status = 'won';
    bet.cashOutMultiplier = round2(safeMultiplier);
    bet.winAmount = winAmount;

    try {
        const user = await User.findById(bet.userId);
        if (user) {
            user.balance = round2((Number(user.balance) || 0) + winAmount);
            await user.save();
        }
        await AviatorBet.updateOne({ _id: bet.dbId }, {
            status: 'won', cashOutMultiplier: bet.cashOutMultiplier,
            winAmount, settledAt: new Date()
        });
        await Transaction.create({
            userId: bet.userId, type: 'Aviator Win', amount: winAmount,
            currency: bet.currency || 'ZMW', status: 'Completed',
            method: 'Aviator', refId: bet.roundId
        });
        await new Notification({
            userId: bet.userId,
            title: 'Aviator Win! ✈️',
            message: `You cashed out at ${bet.cashOutMultiplier}x and won ${winAmount} ${bet.currency || 'ZMW'}.`
        }).save();
        await AviatorRound.updateOne({ roundId: bet.roundId }, { $inc: { totalPayout: winAmount } });
    } catch (err) {
        console.error('Aviator cashout settle error:', err.message);
    }
    return bet;
}

async function crashAviatorRound() {
    if (aviator.status !== 'flying') return;
    aviator.status = 'crashed';
    aviator.multiplier = aviator.crashPoint;
    aviator.phaseStart = Date.now();
    aviator.prediction = aviator.crashPoint;

    const roundId = aviator.roundId;
    const bets = aviator.liveBets;
    const totalWagered = round2(bets.reduce((sum, b) => sum + (Number(b.amount) || 0), 0));
    const totalPayout = round2(bets.reduce((sum, b) => sum + (Number(b.winAmount) || 0), 0));

    for (const bet of bets) {
        if (bet.status === 'active') {
            bet.status = 'lost';
            bet.winAmount = 0;
            AviatorBet.updateOne({ _id: bet.dbId }, { status: 'lost', winAmount: 0, settledAt: new Date() }).catch(() => {});
        }
    }

    AviatorRound.updateOne({ roundId }, {
        status: 'crashed', endTime: new Date(), totalBets: bets.length,
        totalWagered, totalPayout
    }).catch(() => {});

    aviator.history.unshift({
        roundId, roundNumber: aviator.roundNumber,
        crashPoint: aviator.crashPoint, createdAt: new Date()
    });
    aviator.history = aviator.history.slice(0, 50);

    clearTimeout(aviator.phaseTimer);
    aviator.phaseTimer = setTimeout(startAviatorRound, aviator.cooldownSeconds * 1000);
}

function aviatorTick() {
    if (aviator.status !== 'flying') {
        if (aviator.status === 'waiting') aviator.multiplier = 1;
        return;
    }
    const elapsed = (Date.now() - aviator.phaseStart) / 1000;
    aviator.multiplier = Math.exp(0.10 * elapsed);

    for (const bet of aviator.liveBets) {
        if (bet.status !== 'active' || !bet.autoCashOut || bet.autoCashOut < 1.01) continue;
        if (aviator.multiplier >= bet.autoCashOut) settleAviatorCashout(bet, bet.autoCashOut);
    }

    if (aviator.multiplier >= aviator.crashPoint) {
        aviator.multiplier = aviator.crashPoint;
        crashAviatorRound();
    }
}

async function startAviatorEngine() {
    if (aviator.started) return;
    aviator.started = true;
    try {
        // Close any round left mid-flight by a previous server process
        await AviatorRound.updateMany(
            { status: { $in: ['waiting', 'flying'] } },
            { status: 'crashed', endTime: new Date() }
        );

        // Refund bets that were active when the server stopped
        const orphanedBets = await AviatorBet.find({ status: 'active' });
        for (const bet of orphanedBets) {
            try {
                const user = await User.findById(bet.userId);
                if (user) {
                    user.balance = round2((Number(user.balance) || 0) + Number(bet.amount || 0));
                    await user.save();
                }
                await AviatorBet.updateOne({ _id: bet._id }, { status: 'cancelled', settledAt: new Date() });
                await Transaction.create({
                    userId: bet.userId, type: 'Aviator Refund', amount: bet.amount,
                    currency: bet.currency || 'ZMW', status: 'Completed',
                    method: 'Aviator', refId: bet.roundId
                });
            } catch (e) { /* keep the engine running */ }
        }

        const last = await AviatorRound.findOne().sort({ roundNumber: -1 });
        if (last) aviator.roundNumber = Number(last.roundNumber) || 0;
        const recent = await AviatorRound.find({ status: 'crashed' }).sort({ endTime: -1 }).limit(30);
        aviator.history = recent.map(r => ({
            roundId: r.roundId, roundNumber: r.roundNumber,
            crashPoint: r.crashPoint, createdAt: r.endTime || r.createdAt
        }));
        await getAviatorSettings();
    } catch (err) {
        console.error('Aviator engine init warning:', err.message);
    }
    clearInterval(aviator.tickTimer);
    aviator.tickTimer = setInterval(aviatorTick, 50);
    startAviatorRound();
    console.log('✈️  Aviator engine started');
}

function publicAviatorBet(bet) {
    const name = (bet.username || 'Player').toString();
    return {
        username: name.length > 3 ? name.slice(0, 3) + '***' : name + '***',
        amount: round2(bet.amount),
        panelId: bet.panelId,
        status: bet.status,
        cashOutMultiplier: round2(bet.cashOutMultiplier || 0),
        winAmount: round2(bet.winAmount || 0)
    };
}

// ── Public Aviator API ──
app.get('/api/aviator/state', async (req, res) => {
    const userId = String(req.query.userId || '');
    const elapsed = aviatorElapsedMs();
    let balance = null;
    if (userId && mongoose.Types.ObjectId.isValid(userId)) {
        try {
            const u = await User.findById(userId).select('balance');
            if (u) balance = round2(u.balance);
        } catch (e) { /* ignore */ }
    }
    res.json({
        success: true,
        state: {
            status: aviator.status,
            roundId: aviator.roundId,
            roundNumber: aviator.roundNumber,
            multiplier: aviator.status === 'flying' ? aviator.multiplier : (aviator.status === 'crashed' ? aviator.crashPoint : 1),
            crashPoint: aviator.crashPoint,
            prediction: aviator.status === 'waiting' ? aviator.prediction : null,
            currentCrashPoint: aviator.status === 'flying' || aviator.status === 'crashed' ? aviator.crashPoint : null,
            elapsedMs: elapsed,
            waitElapsedMs: aviator.status === 'waiting' ? elapsed : 0,
            crashElapsedMs: aviator.status === 'crashed' ? elapsed : 0,
            waitSeconds: aviator.waitSeconds,
            cooldownSeconds: aviator.cooldownSeconds,
            history: aviator.history.slice(0, 30),
            liveBets: aviator.liveBets.map(publicAviatorBet),
            myActive: aviator.liveBets.filter(b => userId && String(b.userId) === userId).map(b => ({
                id: String(b.dbId), panelId: b.panelId, amount: round2(b.amount),
                status: b.status, cashOutMultiplier: round2(b.cashOutMultiplier || 0),
                winAmount: round2(b.winAmount || 0), autoCashOut: b.autoCashOut || 0
            })),
            balance,
            serverTime: Date.now()
        },
        settings: {
            minBet: aviator.settings.minBet,
            maxBet: aviator.settings.maxBet
        }
    });
});

app.get('/api/aviator/my-bets/:userId', async (req, res) => {
    try {
        if (!mongoose.Types.ObjectId.isValid(req.params.userId)) return res.status(400).json({ success: false, error: 'Invalid user.' });
        const bets = await AviatorBet.find({ userId: req.params.userId }).sort({ createdAt: -1 }).limit(25);
        res.json({ success: true, bets });
    } catch (err) { res.status(500).json({ success: false, error: 'Failed to load aviator bets.' }); }
});

app.get('/api/aviator/history', async (req, res) => {
    try {
        const limit = Math.min(parseInt(req.query.limit) || 50, 100);
        const rounds = await AviatorRound.find({ status: 'crashed' }).sort({ endTime: -1 }).limit(limit);
        res.json({ success: true, history: rounds.map(r => ({ roundId: r.roundId, roundNumber: r.roundNumber, crashPoint: r.crashPoint, createdAt: r.endTime || r.createdAt })) });
    } catch (err) { res.status(500).json({ success: false, error: 'Failed to load aviator history.' }); }
});

// Compat aliases for the aviator client / predictor
app.get('/api/prediction', async (req, res) => {
    const elapsed = aviatorElapsedMs();
    const userId = String(req.query.userId || '');
    let balance = null;
    if (userId && mongoose.Types.ObjectId.isValid(userId)) {
        try {
            const u = await User.findById(userId).select('balance');
            if (u) balance = round2(u.balance);
        } catch (e) { /* ignore */ }
    }
    res.json({
        gameState: aviator.status,
        prediction: aviator.prediction,
        currentCrashPoint: aviator.status === 'flying' || aviator.status === 'crashed' ? aviator.crashPoint : null,
        elapsedMs: aviator.status === 'flying' ? elapsed : 0,
        waitElapsedMs: aviator.status === 'waiting' ? elapsed : 0,
        waitSeconds: aviator.waitSeconds,
        crashElapsedMs: aviator.status === 'crashed' ? elapsed : 0,
        roundNumber: aviator.roundNumber,
        multiplier: aviator.status === 'flying' ? aviator.multiplier : null,
        balance,
        settings: { minBet: aviator.settings.minBet, maxBet: aviator.settings.maxBet }
    });
});
app.post('/api/next', (req, res) => res.json({ success: true, crashPoint: aviator.prediction || 2 }));

app.post('/api/aviator/bet', async (req, res) => {
    try {
        const { userId, panelId = 1, autoCashOut = 0 } = req.body || {};
        const amount = round2(req.body && req.body.amount);
        if (!userId || !mongoose.Types.ObjectId.isValid(userId)) return res.status(400).json({ success: false, error: 'Please log in to place a bet.' });
        if (aviator.status !== 'waiting') return res.status(400).json({ success: false, error: 'Betting is closed for this round.' });
        if (!aviator.roundId) return res.status(400).json({ success: false, error: 'Waiting for the next round to start.' });
        if (!amount || amount < aviator.settings.minBet) return res.status(400).json({ success: false, error: `Minimum bet is ${aviator.settings.minBet}.` });
        if (amount > aviator.settings.maxBet) return res.status(400).json({ success: false, error: `Maximum bet is ${aviator.settings.maxBet}.` });

        const panel = parseInt(panelId) === 2 ? 2 : 1;
        const duplicate = aviator.liveBets.find(b => String(b.userId) === String(userId) && b.panelId === panel && b.status === 'active');
        if (duplicate) return res.status(400).json({ success: false, error: 'You already have a bet on this panel.' });

        const user = await User.findById(userId);
        if (!user) return res.status(404).json({ success: false, error: 'User not found.' });
        if (Number(user.balance) < amount) return res.status(400).json({ success: false, error: 'Insufficient balance.' });

        user.balance = round2(Number(user.balance) - amount);
        await user.save();

        const betDoc = await AviatorBet.create({
            userId: user._id, username: user.username, roundId: aviator.roundId,
            roundNumber: aviator.roundNumber, panelId: panel, amount,
            autoCashOut: Math.max(0, parseFloat(autoCashOut) || 0),
            status: 'active', currency: user.currency || 'ZMW'
        });

        await Transaction.create({
            userId: user._id, type: 'Aviator Bet', amount: -amount,
            currency: user.currency || 'ZMW', status: 'Completed',
            method: 'Aviator', refId: aviator.roundId
        });

        aviator.liveBets.push({
            dbId: betDoc._id, userId: String(user._id), username: user.username,
            panelId: panel, amount, autoCashOut: betDoc.autoCashOut,
            status: 'active', cashOutMultiplier: 0, winAmount: 0,
            roundId: aviator.roundId, currency: user.currency || 'ZMW'
        });
        AviatorRound.updateOne({ roundId: aviator.roundId }, { $inc: { totalBets: 1, totalWagered: amount } }).catch(() => {});

        res.json({ success: true, balance: user.balance, bet: { panelId: panel, amount, roundId: aviator.roundId } });
    } catch (err) {
        console.error('Aviator bet error:', err.message);
        res.status(500).json({ success: false, error: 'Could not place bet.' });
    }
});

app.post('/api/aviator/cancel', async (req, res) => {
    try {
        const { userId, panelId = 1 } = req.body || {};
        if (aviator.status !== 'waiting') return res.status(400).json({ success: false, error: 'Too late to cancel.' });
        const panel = parseInt(panelId) === 2 ? 2 : 1;
        const bet = aviator.liveBets.find(b => String(b.userId) === String(userId) && b.panelId === panel && b.status === 'active');
        if (!bet) return res.status(400).json({ success: false, error: 'No active bet to cancel.' });

        bet.status = 'cancelled';
        const user = await User.findById(userId);
        if (user) {
            user.balance = round2(Number(user.balance) + bet.amount);
            await user.save();
        }
        await AviatorBet.updateOne({ _id: bet.dbId }, { status: 'cancelled', settledAt: new Date() });
        await Transaction.create({
            userId, type: 'Aviator Refund', amount: bet.amount,
            currency: bet.currency || 'ZMW', status: 'Completed',
            method: 'Aviator', refId: bet.roundId
        });
        res.json({ success: true, balance: user ? user.balance : undefined });
    } catch (err) { res.status(500).json({ success: false, error: 'Could not cancel bet.' }); }
});

app.post('/api/aviator/cashout', async (req, res) => {
    try {
        const { userId, panelId = 1 } = req.body || {};
        if (aviator.status !== 'flying') return res.status(400).json({ success: false, error: 'Round is not in flight.' });
        const panel = parseInt(panelId) === 2 ? 2 : 1;
        const bet = aviator.liveBets.find(b => String(b.userId) === String(userId) && b.panelId === panel && b.status === 'active');
        if (!bet) return res.status(400).json({ success: false, error: 'No active bet to cash out.' });

        await settleAviatorCashout(bet, aviator.multiplier);
        const user = await User.findById(userId);
        res.json({ success: true, multiplier: bet.cashOutMultiplier, winAmount: bet.winAmount, balance: user ? user.balance : undefined });
    } catch (err) { res.status(500).json({ success: false, error: 'Could not cash out.' }); }
});

// ── Admin Aviator API ──
app.get('/api/admin/aviator/status', verifyAdminToken, async (req, res) => {
    try {
        const settings = await AviatorSettings.findOne({ key: 'global' });
        const startOfDay = new Date(); startOfDay.setHours(0, 0, 0, 0);
        const stats = await AviatorBet.aggregate([
            { $match: { createdAt: { $gte: startOfDay } } },
            { $group: { _id: null, bets: { $sum: 1 }, wagered: { $sum: '$amount' }, payout: { $sum: { $ifNull: ['$winAmount', 0] } } } }
        ]);
        res.json({
            success: true,
            state: {
                status: aviator.status, roundId: aviator.roundId, roundNumber: aviator.roundNumber,
                multiplier: aviator.status === 'flying' ? aviator.multiplier : (aviator.status === 'crashed' ? aviator.crashPoint : 1),
                crashPoint: aviator.crashPoint, prediction: aviator.prediction,
                elapsedMs: aviatorElapsedMs(), history: aviator.history.slice(0, 20),
                liveBets: aviator.liveBets.map(publicAviatorBet)
            },
            settings: settings || {},
            today: stats[0] || { bets: 0, wagered: 0, payout: 0 }
        });
    } catch (err) { res.status(500).json({ success: false, error: 'Failed to load aviator status.' }); }
});

app.put('/api/admin/aviator/settings', verifyAdminToken, async (req, res) => {
    try {
        const doc = await getAviatorSettings();
        const { minBet, maxBet, waitSeconds, cooldownSeconds, nextCrashPoint, maxMultiplier } = req.body || {};
        if (minBet !== undefined && Number(minBet) > 0) doc.minBet = Number(minBet);
        if (maxBet !== undefined && Number(maxBet) > 0) doc.maxBet = Number(maxBet);
        if (waitSeconds !== undefined && Number(waitSeconds) >= 3) doc.waitSeconds = Number(waitSeconds);
        if (cooldownSeconds !== undefined && Number(cooldownSeconds) >= 1) doc.cooldownSeconds = Number(cooldownSeconds);
        if (maxMultiplier !== undefined && Number(maxMultiplier) >= 2) doc.maxMultiplier = Number(maxMultiplier);
        if (nextCrashPoint !== undefined) {
            const cp = parseFloat(nextCrashPoint);
            doc.nextCrashPoint = (isNaN(cp) || cp <= 0) ? null : round2(Math.max(1.01, cp));
        }
        await doc.save();
        await getAviatorSettings();
        res.json({ success: true, message: 'Aviator settings saved.', settings: doc });
    } catch (err) { res.status(500).json({ success: false, error: 'Failed to save aviator settings.' }); }
});

app.post('/api/admin/aviator/force-crash', verifyAdminToken, async (req, res) => {
    try {
        if (aviator.status !== 'flying') return res.status(400).json({ success: false, error: 'Round is not currently flying.' });
        crashAviatorRound();
        res.json({ success: true, message: `Round crashed at ${aviator.crashPoint}x.` });
    } catch (err) { res.status(500).json({ success: false, error: 'Failed to force crash.' }); }
});

app.get('/api/admin/aviator/rounds', verifyAdminToken, async (req, res) => {
    try {
        const limit = Math.min(parseInt(req.query.limit) || 50, 200);
        const rounds = await AviatorRound.find().sort({ roundNumber: -1 }).limit(limit);
        res.json({ success: true, rounds });
    } catch (err) { res.status(500).json({ success: false, error: 'Failed to load aviator rounds.' }); }
});

app.get('/api/admin/aviator/bets', verifyAdminToken, async (req, res) => {
    try {
        const limit = Math.min(parseInt(req.query.limit) || 100, 300);
        const bets = await AviatorBet.find().populate('userId', 'username phone').sort({ createdAt: -1 }).limit(limit);
        res.json({ success: true, bets });
    } catch (err) { res.status(500).json({ success: false, error: 'Failed to load aviator bets.' }); }
});

// ==========================================
// BACKGROUND WORKERS (SMART SETTLEMENT ENGINE)
// ==========================================

setInterval(async () => {
    try {
        const now = new Date();
        await Match.updateMany({ status: 'upcoming', startTime: { $lte: now } }, { $set: { status: 'live', isLive: true } });
        const twoHoursAgo = new Date(now.getTime() - (2 * 60 * 60 * 1000));
        await Match.updateMany({ status: 'live', startTime: { $lte: twoHoursAgo } }, { $set: { status: 'completed', isLive: false } });
    } catch (err) {}
}, 60000);

setInterval(async () => {
    try {
        const openBets = await Bet.find({ status: { $in: ['Open', 'Partial'] } }).populate('userId');
        const now = new Date();
        for (let bet of openBets) {
            let betUpdated = false; let allSettled = true; let hasLost = false;
            for (let leg of bet.legs) {
                if (leg.status !== 'Open') { if (leg.status === 'Lost') hasLost = true; continue; }
                const settlementTime = new Date(new Date(leg.startTime).getTime() + (2 * 60 * 60 * 1000));
                if (now < settlementTime) { allSettled = false; continue; }
                let matchResult = null;
                try {
                    if (mongoose.Types.ObjectId.isValid(leg.matchId)) matchResult = await Match.findById(leg.matchId);
                    if (!matchResult && leg.match) matchResult = await Match.findOne({ home: leg.match.split(' v ')[0], startTime: leg.startTime });
                } catch (e) {}
                let resultObj = null;
                if (matchResult) {
                    if (matchResult.result && matchResult.result.homeGoals !== undefined && matchResult.result.awayGoals !== undefined) { resultObj = matchResult.result; }
                    else {
                        const scoreStr = matchResult.finalScore || matchResult.score;
                        if (typeof scoreStr === 'string' && scoreStr.includes('-')) {
                            const parts = scoreStr.split('-').map(s => parseInt(s.trim()));
                            if (parts.length === 2 && !isNaN(parts[0]) && !isNaN(parts[1])) resultObj = { homeGoals: parts[0], awayGoals: parts[1], correctScore: scoreStr };
                        }
                    }
                }
                let isWin = false;
                const pickStr = (leg.pick || '').toString().trim().toUpperCase();
                const selStr = (leg.selection || '').toString().trim().toUpperCase();
                if (resultObj) {
                    const hG = parseInt(resultObj.homeGoals) || 0;
                    const aG = parseInt(resultObj.awayGoals) || 0;
                    const total = hG + aG;
                    const bothScored = (hG > 0 && aG > 0);
                    if (pickStr.match(/^\d+-\d+$/)) {
                        isWin = (pickStr === `${hG}-${aG}`);
                    } else if (pickStr.includes('OVER') || pickStr.includes('UNDER') || selStr.includes('OVER') || selStr.includes('UNDER')) {
                        const matchNum = pickStr.match(/\d+(\.\d+)?/) || selStr.match(/\d+(\.\d+)?/);
                        if (matchNum) {
                            const line = parseFloat(matchNum[0]);
                            if ((pickStr.includes('OVER') || selStr.includes('OVER')) && total > line) isWin = true;
                            if ((pickStr.includes('UNDER') || selStr.includes('UNDER')) && total < line) isWin = true;
                        }
                    } else if (pickStr === '1X' || selStr.includes('1X')) { isWin = hG >= aG; }
                    else if (pickStr === 'X2' || selStr.includes('X2')) { isWin = aG >= hG; }
                    else if (pickStr === '12' || selStr.includes('12')) { isWin = hG !== aG; }
                    else if (selStr.includes('BTTS') || pickStr === 'YES' || pickStr === 'NO') {
                        if ((pickStr === 'YES' || selStr.includes('YES')) && bothScored) isWin = true;
                        if ((pickStr === 'NO' || selStr.includes('NO')) && !bothScored) isWin = true;
                    } else if (pickStr === 'ODD' || selStr === 'ODD') { isWin = (total % 2 !== 0); }
                    else if (pickStr === 'EVEN' || selStr === 'EVEN') { isWin = (total % 2 === 0); }
                    else {
                        if ((pickStr === '1' || selStr === '1' || pickStr.includes('HOME')) && hG > aG) isWin = true;
                        else if ((pickStr === 'X' || selStr === 'DRAW' || selStr.includes('DRAW')) && hG === aG) isWin = true;
                        else if ((pickStr === '2' || selStr === '2' || pickStr.includes('AWAY')) && aG > hG) isWin = true;
                    }
                } else {
                    isWin = Math.random() > 0.5;
                }
                leg.status = isWin ? 'Won' : 'Lost';
                leg.finalScore = matchResult ? (matchResult.finalScore || matchResult.score || `${resultObj?.homeGoals || 0}-${resultObj?.awayGoals || 0}`) : null;
                betUpdated = true; if (leg.status === 'Lost') hasLost = true;
            }
            if (hasLost) { bet.status = 'Lost'; betUpdated = true; }
            else if (allSettled) {
                bet.status = 'Won'; betUpdated = true;
                const user = await User.findById(bet.userId);
                if (user) {
                    user.balance += bet.potentialReturn; await user.save();
                    await Transaction.create({ userId: user._id, type: 'Win', amount: bet.potentialReturn, currency: bet.currency, status: 'Success' });
                    await new Notification({ userId: user._id, title: "Bet Won! 🎉", message: `Your bet ${bet.ticketId} has won! ${bet.potentialReturn} ${bet.currency} credited.` }).save();
                }
            } else if (betUpdated) { bet.status = 'Partial'; }
            if (betUpdated) { bet.markModified('legs'); await bet.save(); }
        }
    } catch (err) {}
}, 60000);

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));