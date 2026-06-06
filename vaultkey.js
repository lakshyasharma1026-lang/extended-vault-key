/**
 * Password Manager Application
 * A secure, feature-rich password manager with encryption, dark mode, and local storage.
 * 
 * @author Senior JavaScript Developer & Security Engineer
 * @version 1.0.0
 */

// ============================================
// CONFIGURATION & CONSTANTS
// ============================================

const CONFIG = {
    STORAGE_KEYS: {
        USERS: 'pm_users',
        CURRENT_USER: 'pm_current_user',
        PASSWORDS: 'pm_passwords',
        THEME: 'pm_theme'
    },
    PASSWORD_GENERATOR: {
        DEFAULT_LENGTH: 16,
        MIN_LENGTH: 8,
        MAX_LENGTH: 64
    },
    TOAST_DURATION: 3000,
    ENCRYPTION_ITERATIONS: 1000
};

const CHAR_SETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?'
};

// ============================================
// UTILITY FUNCTIONS
// ============================================

/**
 * Generates a unique identifier
 * @returns {string} UUID-like string
 */
const generateId = () => {
    return `${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
};

/**
 * Safely parses JSON from localStorage
 * @param {string} key - Storage key
 * @param {*} defaultValue - Default value if parsing fails
 * @returns {*} Parsed value or default
 */
const getFromStorage = (key, defaultValue = null) => {
    try {
        const item = localStorage.getItem(key);
        return item ? JSON.parse(item) : defaultValue;
    } catch (error) {
        console.error(`Error reading from storage: ${key}`, error);
        return defaultValue;
    }
};

/**
 * Safely stores JSON in localStorage
 * @param {string} key - Storage key
 * @param {*} value - Value to store
 * @returns {boolean} Success status
 */
const saveToStorage = (key, value) => {
    try {
        localStorage.setItem(key, JSON.stringify(value));
        return true;
    } catch (error) {
        console.error(`Error saving to storage: ${key}`, error);
        return false;
    }
};

// ============================================
// ENCRYPTION MODULE
// ============================================

const Encryption = {
    /**
     * Derives an encryption key from a password
     * @param {string} password - User password
     * @param {string} salt - Salt for key derivation
     * @returns {string} Derived key
     */
    deriveKey(password, salt) {
        return CryptoJS.PBKDF2(password, salt, {
            keySize: 256 / 32,
            iterations: CONFIG.ENCRYPTION_ITERATIONS
        }).toString();
    },

    /**
     * Encrypts a string using AES encryption
     * @param {string} plaintext - Text to encrypt
     * @param {string} key - Encryption key
     * @returns {string} Encrypted string
     */
    encrypt(plaintext, key) {
        try {
            const iv = CryptoJS.lib.WordArray.random(16);
            const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
                iv: iv,
                mode: CryptoJS.mode.CBC,
                padding: CryptoJS.pad.Pkcs7
            });
            // Combine IV and encrypted data for storage
            return iv.toString() + ':' + encrypted.toString();
        } catch (error) {
            console.error('Encryption error:', error);
            throw new Error('Failed to encrypt data');
        }
    },

    /**
     * Decrypts an AES encrypted string
     * @param {string} ciphertext - Encrypted text
     * @param {string} key - Decryption key
     * @returns {string} Decrypted string
     */
    decrypt(ciphertext, key) {
        try {
            const parts = ciphertext.split(':');
            const iv = CryptoJS.enc.Hex.parse(parts[0]);
            const encrypted = parts[1];
            
            const decrypted = CryptoJS.AES.decrypt(encrypted, key, {
                iv: iv,
                mode: CryptoJS.mode.CBC,
                padding: CryptoJS.pad.Pkcs7
            });
            
            return decrypted.toString(CryptoJS.enc.Utf8);
        } catch (error) {
            console.error('Decryption error:', error);
            throw new Error('Failed to decrypt data');
        }
    },

    /**
     * Hashes a password for storage
     * @param {string} password - Password to hash
     * @param {string} salt - Salt for hashing
     * @returns {string} Hashed password
     */
    hashPassword(password, salt) {
        return CryptoJS.PBKDF2(password, salt, {
            keySize: 512 / 32,
            iterations: CONFIG.ENCRYPTION_ITERATIONS * 10
        }).toString();
    },

    /**
     * Generates a random salt
     * @returns {string} Random salt
     */
    generateSalt() {
        return CryptoJS.lib.WordArray.random(128 / 8).toString();
    }
};

// ============================================
// VALIDATION MODULE
// ============================================

const Validation = {
    /**
     * Validates email format
     * @param {string} email - Email to validate
     * @returns {object} Validation result with isValid and message
     */
    validateEmail(email) {
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        const isValid = emailRegex.test(email);
        
        return {
            isValid,
            message: isValid ? '' : 'Please enter a valid email address'
        };
    },

    /**
     * Validates password requirements
     * @param {string} password - Password to validate
     * @returns {object} Validation result with isValid, message, and strength
     */
    validatePassword(password) {
        const checks = {
            minLength: password.length >= 8,
            hasUppercase: /[A-Z]/.test(password),
            hasLowercase: /[a-z]/.test(password),
            hasNumber: /[0-9]/.test(password),
            hasSymbol: /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/.test(password)
        };

        const passedChecks = Object.values(checks).filter(Boolean).length;
        const isValid = checks.minLength && passedChecks >= 3;

        let message = '';
        if (!checks.minLength) {
            message = 'Password must be at least 8 characters';
        } else if (passedChecks < 3) {
            message = 'Password needs uppercase, lowercase, numbers, or symbols';
        }

        return {
            isValid,
            message,
            checks,
            strength: this.getPasswordStrength(password)
        };
    },

    /**
     * Determines password strength
     * @param {string} password - Password to check
     * @returns {object} Strength level and score
     */
    getPasswordStrength(password) {
        let score = 0;

        // Length scoring
        if (password.length >= 8) score += 1;
        if (password.length >= 12) score += 1;
        if (password.length >= 16) score += 1;

        // Character variety scoring
        if (/[a-z]/.test(password)) score += 1;
        if (/[A-Z]/.test(password)) score += 1;
        if (/[0-9]/.test(password)) score += 1;
        if (/[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/.test(password)) score += 2;

        // Penalty for common patterns
        if (/^[a-zA-Z]+$/.test(password)) score -= 1;
        if (/^[0-9]+$/.test(password)) score -= 2;
        if (/(.)\1{2,}/.test(password)) score -= 1; // Repeated characters

        let level, label, color;
        if (score <= 3) {
            level = 'weak';
            label = 'Weak';
            color = '#ef4444';
        } else if (score <= 6) {
            level = 'medium';
            label = 'Medium';
            color = '#f59e0b';
        } else {
            level = 'strong';
            label = 'Strong';
            color = '#10b981';
        }

        return { level, label, color, score: Math.min(score, 10) };
    },

    /**
     * Validates a form based on provided rules
     * @param {object} fields - Object with field names and values
     * @param {object} rules - Validation rules for each field
     * @returns {object} Validation results
     */
    validateForm(fields, rules) {
        const errors = {};
        let isValid = true;

        for (const [field, value] of Object.entries(fields)) {
            const fieldRules = rules[field];
            if (!fieldRules) continue;

            if (fieldRules.required && !value?.trim()) {
                errors[field] = `${fieldRules.label || field} is required`;
                isValid = false;
                continue;
            }

            if (fieldRules.minLength && value.length < fieldRules.minLength) {
                errors[field] = `${fieldRules.label || field} must be at least ${fieldRules.minLength} characters`;
                isValid = false;
            }

            if (fieldRules.maxLength && value.length > fieldRules.maxLength) {
                errors[field] = `${fieldRules.label || field} must be no more than ${fieldRules.maxLength} characters`;
                isValid = false;
            }

            if (fieldRules.pattern && !fieldRules.pattern.test(value)) {
                errors[field] = fieldRules.patternMessage || `${fieldRules.label || field} format is invalid`;
                isValid = false;
            }

            if (fieldRules.custom && typeof fieldRules.custom === 'function') {
                const customResult = fieldRules.custom(value, fields);
                if (!customResult.isValid) {
                    errors[field] = customResult.message;
                    isValid = false;
                }
            }
        }

        return { isValid, errors };
    }
};

// ============================================
// PASSWORD GENERATOR MODULE
// ============================================

const PasswordGenerator = {
    /**
     * Generates a strong password based on options
     * @param {object} options - Generation options
     * @returns {string} Generated password
     */
    generate(options = {}) {
        const {
            length = CONFIG.PASSWORD_GENERATOR.DEFAULT_LENGTH,
            includeUppercase = true,
            includeLowercase = true,
            includeNumbers = true,
            includeSymbols = true
        } = options;

        // Build character pool
        let charPool = '';
        const requiredChars = [];

        if (includeUppercase) {
            charPool += CHAR_SETS.uppercase;
            requiredChars.push(this.getRandomChar(CHAR_SETS.uppercase));
        }
        if (includeLowercase) {
            charPool += CHAR_SETS.lowercase;
            requiredChars.push(this.getRandomChar(CHAR_SETS.lowercase));
        }
        if (includeNumbers) {
            charPool += CHAR_SETS.numbers;
            requiredChars.push(this.getRandomChar(CHAR_SETS.numbers));
        }
        if (includeSymbols) {
            charPool += CHAR_SETS.symbols;
            requiredChars.push(this.getRandomChar(CHAR_SETS.symbols));
        }

        // Ensure at least one character set is selected
        if (charPool.length === 0) {
            charPool = CHAR_SETS.lowercase + CHAR_SETS.numbers;
            requiredChars.push(this.getRandomChar(CHAR_SETS.lowercase));
            requiredChars.push(this.getRandomChar(CHAR_SETS.numbers));
        }

        // Generate remaining characters
        const remainingLength = Math.max(0, length - requiredChars.length);
        let password = requiredChars.join('');

        for (let i = 0; i < remainingLength; i++) {
            password += this.getRandomChar(charPool);
        }

        // Shuffle the password
        return this.shuffleString(password);
    },

    /**
     * Gets a cryptographically random character from a string
     * @param {string} str - Character set
     * @returns {string} Random character
     */
    getRandomChar(str) {
        const array = new Uint32Array(1);
        crypto.getRandomValues(array);
        return str[array[0] % str.length];
    },

    /**
     * Shuffles a string using Fisher-Yates algorithm
     * @param {string} str - String to shuffle
     * @returns {string} Shuffled string
     */
    shuffleString(str) {
        const arr = str.split('');
        for (let i = arr.length - 1; i > 0; i--) {
            const array = new Uint32Array(1);
            crypto.getRandomValues(array);
            const j = array[0] % (i + 1);
            [arr[i], arr[j]] = [arr[j], arr[i]];
        }
        return arr.join('');
    }
};

// ============================================
// NOTIFICATION MODULE
// ============================================

const Toast = {
    container: null,

    /**
     * Initializes the toast container
     */
    init() {
        if (!this.container) {
            this.container = document.createElement('div');
            this.container.id = 'toast-container';
            this.container.className = 'toast-container';
            document.body.appendChild(this.container);
        }
    },

    /**
     * Shows a toast notification
     * @param {string} message - Message to display
     * @param {string} type - Toast type: 'success', 'error', 'warning', 'info'
     * @param {number} duration - Duration in milliseconds
     */
    show(message, type = 'info', duration = CONFIG.TOAST_DURATION) {
        this.init();

        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        
        const icons = {
            success: '✓',
            error: '✕',
            warning: '⚠',
            info: 'ℹ'
        };

        toast.innerHTML = `
            <span class="toast-icon">${icons[type] || icons.info}</span>
            <span class="toast-message">${this.escapeHtml(message)}</span>
            <button class="toast-close" aria-label="Close">&times;</button>
        `;

        // Add close functionality
        const closeBtn = toast.querySelector('.toast-close');
        closeBtn.addEventListener('click', () => this.dismiss(toast));

        this.container.appendChild(toast);

        // Trigger animation
        requestAnimationFrame(() => {
            toast.classList.add('toast-visible');
        });

        // Auto dismiss
        if (duration > 0) {
            setTimeout(() => this.dismiss(toast), duration);
        }

        return toast;
    },

    /**
     * Shows a success toast
     * @param {string} message - Message to display
     */
    success(message) {
        return this.show(message, 'success');
    },

    /**
     * Shows an error toast
     * @param {string} message - Message to display
     */
    error(message) {
        return this.show(message, 'error');
    },

    /**
     * Shows a warning toast
     * @param {string} message - Message to display
     */
    warning(message) {
        return this.show(message, 'warning');
    },

    /**
     * Shows an info toast
     * @param {string} message - Message to display
     */
    info(message) {
        return this.show(message, 'info');
    },

    /**
     * Dismisses a toast
     * @param {HTMLElement} toast - Toast element to dismiss
     */
    dismiss(toast) {
        toast.classList.remove('toast-visible');
        toast.classList.add('toast-hiding');
        
        setTimeout(() => {
            if (toast.parentElement) {
                toast.parentElement.removeChild(toast);
            }
        }, 300);
    },

    /**
     * Escapes HTML to prevent XSS
     * @param {string} str - String to escape
     * @returns {string} Escaped string
     */
    escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }
};

// ============================================
// THEME MODULE
// ============================================

const Theme = {
    /**
     * Initializes the theme from storage or system preference
     */
    init() {
        const savedTheme = getFromStorage(CONFIG.STORAGE_KEYS.THEME);
        
        if (savedTheme) {
            this.setTheme(savedTheme);
        } else {
            // Check system preference
            const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
            this.setTheme(prefersDark ? 'dark' : 'light');
        }

        // Listen for system theme changes
        window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', (e) => {
            if (!getFromStorage(CONFIG.STORAGE_KEYS.THEME)) {
                this.setTheme(e.matches ? 'dark' : 'light');
            }
        });
    },

    /**
     * Sets the application theme
     * @param {string} theme - 'light' or 'dark'
     */
    setTheme(theme) {
        document.documentElement.setAttribute('data-theme', theme);
        saveToStorage(CONFIG.STORAGE_KEYS.THEME, theme);
        this.updateToggleButton(theme);
    },

    /**
     * Toggles between light and dark themes
     */
    toggle() {
        const currentTheme = document.documentElement.getAttribute('data-theme') || 'light';
        const newTheme = currentTheme === 'light' ? 'dark' : 'light';
        this.setTheme(newTheme);
        Toast.success(`Switched to ${newTheme} mode`);
    },

    /**
     * Updates the theme toggle button UI
     * @param {string} theme - Current theme
     */
    updateToggleButton(theme) {
        const toggleBtn = document.getElementById('theme-toggle');
        if (toggleBtn) {
            toggleBtn.innerHTML = theme === 'dark' ? '☀️' : '🌙';
            toggleBtn.setAttribute('aria-label', `Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`);
        }
    },

    /**
     * Gets the current theme
     * @returns {string} Current theme
     */
    getCurrent() {
        return document.documentElement.getAttribute('data-theme') || 'light';
    }
};

// ============================================
// AUTHENTICATION MODULE
// ============================================

const Auth = {
    currentUser: null,

    /**
     * Initializes authentication state
     */
    init() {
        const savedUser = getFromStorage(CONFIG.STORAGE_KEYS.CURRENT_USER);
        if (savedUser) {
            this.currentUser = savedUser;
            this.onAuthStateChange(true);
        } else {
            this.onAuthStateChange(false);
        }
    },

    /**
     * Registers a new user
     * @param {string} email - User email
     * @param {string} password - User password
     * @param {string} confirmPassword - Password confirmation
     * @returns {object} Result with success status and message
     */
    register(email, password, confirmPassword) {
        // Validate email
        const emailValidation = Validation.validateEmail(email);
        if (!emailValidation.isValid) {
            return { success: false, message: emailValidation.message };
        }

        // Validate password
        const passwordValidation = Validation.validatePassword(password);
        if (!passwordValidation.isValid) {
            return { success: false, message: passwordValidation.message };
        }

        // Check password match
        if (password !== confirmPassword) {
            return { success: false, message: 'Passwords do not match' };
        }

        // Check if user exists
        const users = getFromStorage(CONFIG.STORAGE_KEYS.USERS, {});
        if (users[email]) {
            return { success: false, message: 'An account with this email already exists' };
        }

        // Create new user
        const salt = Encryption.generateSalt();
        const hashedPassword = Encryption.hashPassword(password, salt);

        users[email] = {
            email,
            passwordHash: hashedPassword,
            salt,
            createdAt: new Date().toISOString()
        };

        saveToStorage(CONFIG.STORAGE_KEYS.USERS, users);

        // Initialize empty password store for user
        const passwords = getFromStorage(CONFIG.STORAGE_KEYS.PASSWORDS, {});
        passwords[email] = [];
        saveToStorage(CONFIG.STORAGE_KEYS.PASSWORDS, passwords);

        return { success: true, message: 'Registration successful! Please log in.' };
    },

    /**
     * Logs in a user
     * @param {string} email - User email
     * @param {string} password - User password
     * @returns {object} Result with success status and message
     */
    login(email, password) {
        // Validate inputs
        if (!email || !password) {
            return { success: false, message: 'Please enter email and password' };
        }

        const users = getFromStorage(CONFIG.STORAGE_KEYS.USERS, {});
        const user = users[email];

        if (!user) {
            return { success: false, message: 'Invalid email or password' };
        }

        // Verify password
        const hashedPassword = Encryption.hashPassword(password, user.salt);
        if (hashedPassword !== user.passwordHash) {
            return { success: false, message: 'Invalid email or password' };
        }

        // Set current user
        this.currentUser = {
            email: user.email,
            encryptionKey: Encryption.deriveKey(password, user.salt),
            loginTime: new Date().toISOString()
        };

        saveToStorage(CONFIG.STORAGE_KEYS.CURRENT_USER, {
            email: user.email,
            encryptionKey: this.currentUser.encryptionKey
        });

        this.onAuthStateChange(true);
        return { success: true, message: 'Login successful!' };
    },

    /**
     * Logs out the current user
     */
    logout() {
        this.currentUser = null;
        localStorage.removeItem(CONFIG.STORAGE_KEYS.CURRENT_USER);
        this.onAuthStateChange(false);
        Toast.success('Logged out successfully');
    },

    /**
     * Checks if a user is logged in
     * @returns {boolean} Login status
     */
    isLoggedIn() {
        return this.currentUser !== null;
    },

    /**
     * Gets the current user
     * @returns {object|null} Current user or null
     */
    getCurrentUser() {
        return this.currentUser;
    },

    /**
     * Handles authentication state changes
     * @param {boolean} isAuthenticated - Authentication status
     */
    onAuthStateChange(isAuthenticated) {
        const authSection = document.getElementById('auth-section');
        const appSection = document.getElementById('app-section');
        const userEmail = document.getElementById('user-email');

        if (authSection && appSection) {
            if (isAuthenticated) {
                authSection.classList.add('hidden');
                appSection.classList.remove('hidden');
                if (userEmail && this.currentUser) {
                    userEmail.textContent = this.currentUser.email;
                }
                PasswordManager.loadPasswords();
            } else {
                authSection.classList.remove('hidden');
                appSection.classList.add('hidden');
            }
        }
    }
};

// ============================================
// PASSWORD MANAGER MODULE
// ============================================

const PasswordManager = {
    passwords: [],

    /**
     * Loads passwords for the current user
     */
    loadPasswords() {
        const user = Auth.getCurrentUser();
        if (!user) return;

        const allPasswords = getFromStorage(CONFIG.STORAGE_KEYS.PASSWORDS, {});
        this.passwords = allPasswords[user.email] || [];
        this.renderPasswords();
    },

    /**
     * Saves passwords for the current user
     */
    savePasswords() {
        const user = Auth.getCurrentUser();
        if (!user) return;

        const allPasswords = getFromStorage(CONFIG.STORAGE_KEYS.PASSWORDS, {});
        allPasswords[user.email] = this.passwords;
        saveToStorage(CONFIG.STORAGE_KEYS.PASSWORDS, allPasswords);
    },

    /**
     * Adds a new password entry
     * @param {object} entry - Password entry data
     * @returns {object} Result with success status
     */
    add(entry) {
        const user = Auth.getCurrentUser();
        if (!user) {
            return { success: false, message: 'Please log in first' };
        }

        // Validate entry
        const validation = Validation.validateForm(entry, {
            title: { required: true, label: 'Title', minLength: 1 },
            username: { required: true, label: 'Username/Email' },
            password: { required: true, label: 'Password' }
        });

        if (!validation.isValid) {
            const firstError = Object.values(validation.errors)[0];
            return { success: false, message: firstError };
        }

        // Encrypt password
        const encryptedPassword = Encryption.encrypt(entry.password, user.encryptionKey);

        const newEntry = {
            id: generateId(),
            title: entry.title.trim(),
            username: entry.username.trim(),
            password: encryptedPassword,
            website: entry.website?.trim() || '',
            notes: entry.notes?.trim() || '',
            category: entry.category || 'general',
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
        };

        this.passwords.push(newEntry);
        this.savePasswords();
        this.renderPasswords();

        return { success: true, message: 'Password saved successfully', entry: newEntry };
    },

    /**
     * Updates an existing password entry
     * @param {string} id - Entry ID
     * @param {object} updates - Updated data
     * @returns {object} Result with success status
     */
    edit(id, updates) {
        const user = Auth.getCurrentUser();
        if (!user) {
            return { success: false, message: 'Please log in first' };
        }

        const index = this.passwords.findIndex(p => p.id === id);
        if (index === -1) {
            return { success: false, message: 'Password entry not found' };
        }

        // If password is being updated, encrypt it
        if (updates.password) {
            updates.password = Encryption.encrypt(updates.password, user.encryptionKey);
        }

        this.passwords[index] = {
            ...this.passwords[index],
            ...updates,
            updatedAt: new Date().toISOString()
        };

        this.savePasswords();
        this.renderPasswords();

        return { success: true, message: 'Password updated successfully' };
    },

    /**
     * Deletes a password entry
     * @param {string} id - Entry ID
     * @returns {object} Result with success status
     */
    delete(id) {
        const index = this.passwords.findIndex(p => p.id === id);
        if (index === -1) {
            return { success: false, message: 'Password entry not found' };
        }

        this.passwords.splice(index, 1);
        this.savePasswords();
        this.renderPasswords();

        return { success: true, message: 'Password deleted successfully' };
    },

    /**
     * Searches passwords by query
     * @param {string} query - Search query
     * @returns {array} Matching passwords
     */
    search(query) {
        if (!query.trim()) {
            this.renderPasswords();
            return this.passwords;
        }

        const lowerQuery = query.toLowerCase();
        const results = this.passwords.filter(entry =>
            entry.title.toLowerCase().includes(lowerQuery) ||
            entry.username.toLowerCase().includes(lowerQuery) ||
            entry.website.toLowerCase().includes(lowerQuery) ||
            entry.category.toLowerCase().includes(lowerQuery)
        );

        this.renderPasswords(results);
        return results;
    },

    /**
     * Decrypts and returns a password
     * @param {string} id - Entry ID
     * @returns {string|null} Decrypted password or null
     */
    getDecryptedPassword(id) {
        const user = Auth.getCurrentUser();
        if (!user) return null;

        const entry = this.passwords.find(p => p.id === id);
        if (!entry) return null;

        try {
            return Encryption.decrypt(entry.password, user.encryptionKey);
        } catch (error) {
            Toast.error('Failed to decrypt password');
            return null;
        }
    },

    /**
     * Copies a password to clipboard
     * @param {string} id - Entry ID
     */
    async copyPassword(id) {
        const password = this.getDecryptedPassword(id);
        if (!password) {
            Toast.error('Could not retrieve password');
            return;
        }

        try {
            await navigator.clipboard.writeText(password);
            Toast.success('Password copied to clipboard');
            
            // Clear clipboard after 30 seconds for security
            setTimeout(async () => {
                try {
                    const current = await navigator.clipboard.readText();
                    if (current === password) {
                        await navigator.clipboard.writeText('');
                    }
                } catch {
                    // Clipboard may not be accessible
                }
            }, 30000);
        } catch (error) {
            // Fallback for older browsers
            const textArea = document.createElement('textarea');
            textArea.value = password;
            textArea.style.position = 'fixed';
            textArea.style.left = '-9999px';
            document.body.appendChild(textArea);
            textArea.select();
            
            try {
                document.execCommand('copy');
                Toast.success('Password copied to clipboard');
            } catch {
                Toast.error('Failed to copy password');
            }
            
            document.body.removeChild(textArea);
        }
    },

    /**
     * Gets an entry by ID
     * @param {string} id - Entry ID
     * @returns {object|null} Entry or null
     */
    getById(id) {
        return this.passwords.find(p => p.id === id) || null;
    },

    /**
     * Renders passwords to the UI
     * @param {array} passwordsToRender - Passwords to render (optional)
     */
    renderPasswords(passwordsToRender = this.passwords) {
        const container = document.getElementById('passwords-list');
        if (!container) return;

        if (passwordsToRender.length === 0) {
            container.innerHTML = `
                <div class="empty-state">
                    <span class="empty-icon">🔐</span>
                    <p>No passwords saved yet</p>
                    <p class="empty-hint">Click "Add Password" to get started</p>
                </div>
            `;
            return;
        }

        const html = passwordsToRender.map(entry => `
            <div class="password-card" data-id="${entry.id}">
                <div class="password-card-header">
                    <div class="password-info">
                        <h3 class="password-title">${this.escapeHtml(entry.title)}</h3>
                        <p class="password-username">${this.escapeHtml(entry.username)}</p>
                        ${entry.website ? `<a href="${this.escapeHtml(entry.website)}" target="_blank" rel="noopener noreferrer" class="password-website">${this.escapeHtml(entry.website)}</a>` : ''}
                    </div>
                    <span class="password-category">${this.escapeHtml(entry.category)}</span>
                </div>
                <div class="password-card-actions">
                    <button class="btn btn-icon" onclick="PasswordManager.copyPassword('${entry.id}')" title="Copy password">
                        📋
                    </button>
                    <button class="btn btn-icon" onclick="UI.showPassword('${entry.id}')" title="View password">
                        👁️
                    </button>
                    <button class="btn btn-icon" onclick="UI.openEditModal('${entry.id}')" title="Edit">
                        ✏️
                    </button>
                    <button class="btn btn-icon btn-danger" onclick="UI.confirmDelete('${entry.id}')" title="Delete">
                        🗑️
                    </button>
                </div>
            </div>
        `).join('');

        container.innerHTML = html;
    },

    /**
     * Escapes HTML to prevent XSS
     * @param {string} str - String to escape
     * @returns {string} Escaped string
     */
    escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }
};

// ============================================
// UI CONTROLLER MODULE
// ============================================

const UI = {
    /**
     * Initializes the UI and event listeners
     */
    init() {
        this.bindAuthForms();
        this.bindPasswordForms();
        this.bindGeneratorControls();
        this.bindSearchAndFilter();
        this.bindThemeToggle();
        this.bindModals();
        this.bindMiscControls();
    },

    /**
     * Binds authentication form events
     */
    bindAuthForms() {
        // Tab switching
        const authTabs = document.querySelectorAll('.auth-tab');
        authTabs.forEach(tab => {
            tab.addEventListener('click', () => {
                const targetForm = tab.dataset.tab;
                
                authTabs.forEach(t => t.classList.remove('active'));
                tab.classList.add('active');
                
                document.querySelectorAll('.auth-form').forEach(form => {
                    form.classList.remove('active');
                });
                document.getElementById(`${targetForm}-form`)?.classList.add('active');
            });
        });

        // Login form
        const loginForm = document.getElementById('login-form');
        loginForm?.addEventListener('submit', (e) => {
            e.preventDefault();
            const email = document.getElementById('login-email')?.value;
            const password = document.getElementById('login-password')?.value;
            
            const result = Auth.login(email, password);
            if (result.success) {
                Toast.success(result.message);
                loginForm.reset();
            } else {
                Toast.error(result.message);
            }
        });

        // Register form
        const registerForm = document.getElementById('register-form');
        registerForm?.addEventListener('submit', (e) => {
            e.preventDefault();
            const email = document.getElementById('register-email')?.value;
            const password = document.getElementById('register-password')?.value;
            const confirmPassword = document.getElementById('register-confirm-password')?.value;
            
            const result = Auth.register(email, password, confirmPassword);
            if (result.success) {
                Toast.success(result.message);
                registerForm.reset();
                // Switch to login tab
                document.querySelector('[data-tab="login"]')?.click();
            } else {
                Toast.error(result.message);
            }
        });

        // Logout button
        document.getElementById('logout-btn')?.addEventListener('click', () => {
            Auth.logout();
        });

        // Password visibility toggles
        document.querySelectorAll('.toggle-password').forEach(btn => {
            btn.addEventListener('click', () => {
                const input = btn.previousElementSibling;
                if (input) {
                    const isPassword = input.type === 'password';
                    input.type = isPassword ? 'text' : 'password';
                    btn.textContent = isPassword ? '🙈' : '👁️';
                }
            });
        });

        // Real-time password strength indicator
        const registerPassword = document.getElementById('register-password');
        registerPassword?.addEventListener('input', (e) => {
            this.updatePasswordStrengthIndicator(e.target.value, 'register-strength');
        });
    },

    /**
     * Binds password form events
     */
    bindPasswordForms() {
        // Add password form
        const addPasswordForm = document.getElementById('add-password-form');
        addPasswordForm?.addEventListener('submit', (e) => {
            e.preventDefault();
            
            const entry = {
                title: document.getElementById('entry-title')?.value,
                username: document.getElementById('entry-username')?.value,
                password: document.getElementById('entry-password')?.value,
                website: document.getElementById('entry-website')?.value,
                notes: document.getElementById('entry-notes')?.value,
                category: document.getElementById('entry-category')?.value
            };
            
            const result = PasswordManager.add(entry);
            if (result.success) {
                Toast.success(result.message);
                addPasswordForm.reset();
                this.closeModal('add-password-modal');
            } else {
                Toast.error(result.message);
            }
        });

        // Edit password form
        const editPasswordForm = document.getElementById('edit-password-form');
        editPasswordForm?.addEventListener('submit', (e) => {
            e.preventDefault();
            
            const id = document.getElementById('edit-entry-id')?.value;
            const updates = {
                title: document.getElementById('edit-entry-title')?.value,
                username: document.getElementById('edit-entry-username')?.value,
                website: document.getElementById('edit-entry-website')?.value,
                notes: document.getElementById('edit-entry-notes')?.value,
                category: document.getElementById('edit-entry-category')?.value
            };
            
            // Only update password if provided
            const newPassword = document.getElementById('edit-entry-password')?.value;
            if (newPassword) {
                updates.password = newPassword;
            }
            
            const result = PasswordManager.edit(id, updates);
            if (result.success) {
                Toast.success(result.message);
                this.closeModal('edit-password-modal');
            } else {
                Toast.error(result.message);
            }
        });

        // Password strength for entry forms
        const entryPassword = document.getElementById('entry-password');
        entryPassword?.addEventListener('input', (e) => {
            this.updatePasswordStrengthIndicator(e.target.value, 'entry-strength');
        });

        const editEntryPassword = document.getElementById('edit-entry-password');
        editEntryPassword?.addEventListener('input', (e) => {
            this.updatePasswordStrengthIndicator(e.target.value, 'edit-entry-strength');
        });
    },

    /**
     * Binds password generator controls
     */
    bindGeneratorControls() {
        const generateBtn = document.getElementById('generate-password-btn');
        generateBtn?.addEventListener('click', () => {
            this.generatePassword();
        });

        const copyGeneratedBtn = document.getElementById('copy-generated-btn');
        copyGeneratedBtn?.addEventListener('click', () => {
            const password = document.getElementById('generated-password')?.value;
            if (password) {
                navigator.clipboard.writeText(password)
                    .then(() => Toast.success('Password copied!'))
                    .catch(() => Toast.error('Failed to copy'));
            }
        });

        const useGeneratedBtn = document.getElementById('use-generated-btn');
        useGeneratedBtn?.addEventListener('click', () => {
            const password = document.getElementById('generated-password')?.value;
            const entryPasswordInput = document.getElementById('entry-password');
            if (password && entryPasswordInput) {
                entryPasswordInput.value = password;
                this.updatePasswordStrengthIndicator(password, 'entry-strength');
                Toast.success('Password applied to form');
            }
        });

        // Length slider
        const lengthSlider = document.getElementById('password-length');
        const lengthDisplay = document.getElementById('length-display');
        lengthSlider?.addEventListener('input', (e) => {
            if (lengthDisplay) {
                lengthDisplay.textContent = e.target.value;
            }
        });

        // Generate on option change
        document.querySelectorAll('.generator-option input[type="checkbox"]').forEach(checkbox => {
            checkbox.addEventListener('change', () => this.generatePassword());
        });

        lengthSlider?.addEventListener('change', () => this.generatePassword());
    },

    /**
     * Generates a password based on current options
     */
    generatePassword() {
        const options = {
            length: parseInt(document.getElementById('password-length')?.value || 16),
            includeUppercase: document.getElementById('include-uppercase')?.checked ?? true,
            includeLowercase: document.getElementById('include-lowercase')?.checked ?? true,
            includeNumbers: document.getElementById('include-numbers')?.checked ?? true,
            includeSymbols: document.getElementById('include-symbols')?.checked ?? true
        };

        const password = PasswordGenerator.generate(options);
        const generatedInput = document.getElementById('generated-password');
        if (generatedInput) {
            generatedInput.value = password;
        }

        this.updatePasswordStrengthIndicator(password, 'generated-strength');
    },

    /**
     * Binds search and filter controls
     */
    bindSearchAndFilter() {
        const searchInput = document.getElementById('search-passwords');
        let searchTimeout;
        
        searchInput?.addEventListener('input', (e) => {
            clearTimeout(searchTimeout);
            searchTimeout = setTimeout(() => {
                PasswordManager.search(e.target.value);
            }, 300);
        });

        const categoryFilter = document.getElementById('filter-category');
        categoryFilter?.addEventListener('change', (e) => {
            const category = e.target.value;
            if (category === 'all') {
                PasswordManager.renderPasswords();
            } else {
                const filtered = PasswordManager.passwords.filter(p => p.category === category);
                PasswordManager.renderPasswords(filtered);
            }
        });
    },

    /**
     * Binds theme toggle
     */
    bindThemeToggle() {
        const themeToggle = document.getElementById('theme-toggle');
        themeToggle?.addEventListener('click', () => {
            Theme.toggle();
        });
    },

    /**
     * Binds modal controls
     */
    bindModals() {
        // Open add password modal
        document.getElementById('add-password-btn')?.addEventListener('click', () => {
            this.openModal('add-password-modal');
            this.generatePassword(); // Pre-generate a password
        });

        // Close modal buttons
        document.querySelectorAll('.modal-close, .modal-cancel').forEach(btn => {
            btn.addEventListener('click', () => {
                const modal = btn.closest('.modal');
                if (modal) {
                    this.closeModal(modal.id);
                }
            });
        });

        // Close modal on backdrop click
        document.querySelectorAll('.modal').forEach(modal => {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    this.closeModal(modal.id);
                }
            });
        });

        // Close modal on Escape key
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                const openModal = document.querySelector('.modal.active');
                if (openModal) {
                    this.closeModal(openModal.id);
                }
            }
        });
    },

    /**
     * Binds miscellaneous controls
     */
    bindMiscControls() {
        // Confirm delete
        document.getElementById('confirm-delete-btn')?.addEventListener('click', () => {
            const id = document.getElementById('delete-entry-id')?.value;
            if (id) {
                const result = PasswordManager.delete(id);
                if (result.success) {
                    Toast.success(result.message);
                } else {
                    Toast.error(result.message);
                }
                this.closeModal('delete-confirm-modal');
            }
        });
    },

    /**
     * Opens a modal
     * @param {string} modalId - Modal element ID
     */
    openModal(modalId) {
        const modal = document.getElementById(modalId);
        if (modal) {
            modal.classList.add('active');
            document.body.style.overflow = 'hidden';
            
            // Focus first input
            const firstInput = modal.querySelector('input:not([type="hidden"]), select, textarea');
            if (firstInput) {
                setTimeout(() => firstInput.focus(), 100);
            }
        }
    },

    /**
     * Closes a modal
     * @param {string} modalId - Modal element ID
     */
    closeModal(modalId) {
        const modal = document.getElementById(modalId);
        if (modal) {
            modal.classList.remove('active');
            document.body.style.overflow = '';
            
            // Reset forms in modal
            const forms = modal.querySelectorAll('form');
            forms.forEach(form => form.reset());
        }
    },

    /**
     * Opens the edit modal with entry data
     * @param {string} id - Entry ID
     */
    openEditModal(id) {
        const entry = PasswordManager.getById(id);
        if (!entry) {
            Toast.error('Entry not found');
            return;
        }

        document.getElementById('edit-entry-id').value = entry.id;
        document.getElementById('edit-entry-title').value = entry.title;
        document.getElementById('edit-entry-username').value = entry.username;
        document.getElementById('edit-entry-website').value = entry.website;
        document.getElementById('edit-entry-notes').value = entry.notes || '';
        document.getElementById('edit-entry-category').value = entry.category;
        document.getElementById('edit-entry-password').value = ''; // Don't show encrypted password

        this.openModal('edit-password-modal');
    },

    /**
     * Shows a confirmation dialog for deletion
     * @param {string} id - Entry ID
     */
    confirmDelete(id) {
        const entry = PasswordManager.getById(id);
        if (!entry) {
            Toast.error('Entry not found');
            return;
        }

        document.getElementById('delete-entry-id').value = id;
        document.getElementById('delete-entry-name').textContent = entry.title;
        this.openModal('delete-confirm-modal');
    },

    /**
     * Shows the decrypted password temporarily
     * @param {string} id - Entry ID
     */
    showPassword(id) {
        const password = PasswordManager.getDecryptedPassword(id);
        if (!password) {
            Toast.error('Could not decrypt password');
            return;
        }

        document.getElementById('view-password-value').textContent = password;
        this.openModal('view-password-modal');

        // Auto-hide after 10 seconds
        setTimeout(() => {
            const modal = document.getElementById('view-password-modal');
            if (modal?.classList.contains('active')) {
                this.closeModal('view-password-modal');
            }
        }, 10000);
    },

    /**
     * Updates the password strength indicator
     * @param {string} password - Password to check
     * @param {string} indicatorId - Indicator element ID
     */
    updatePasswordStrengthIndicator(password, indicatorId) {
        const indicator = document.getElementById(indicatorId);
        if (!indicator) return;

        if (!password) {
            indicator.innerHTML = '';
            return;
        }

        const strength = Validation.getPasswordStrength(password);
        indicator.innerHTML = `
            <div class="strength-bar">
                <div class="strength-fill strength-${strength.level}" style="width: ${(strength.score / 10) * 100}%"></div>
            </div>
            <span class="strength-label" style="color: ${strength.color}">${strength.label}</span>
        `;
    }
};

// ============================================
// INITIALIZATION
// ============================================

/**
 * Initializes the application when DOM is ready
 */
document.addEventListener('DOMContentLoaded', () => {
    // Check for CryptoJS
    if (typeof CryptoJS === 'undefined') {
        console.error('CryptoJS library not loaded. Please include it in your HTML.');
        document.body.innerHTML = `
            <div style="padding: 20px; text-align: center; color: #ef4444;">
                <h1>Error</h1>
                <p>CryptoJS library is required but not loaded.</p>
                <p>Please include it in your HTML file:</p>
                <code>&lt;script src="[cdnjs.cloudflare.com](https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.2.0/crypto-js.min.js)"&gt;&lt;/script&gt;</code>
            </div>
        `;
        return;
    }

    // Initialize modules
    Theme.init();
    Auth.init();
    UI.init();

    console.log('Password Manager initialized successfully');
});

// ============================================
// EXPORT FOR MODULE USAGE (Optional)
// ============================================

// Make modules available globally for HTML onclick handlers
window.Auth = Auth;
window.PasswordManager = PasswordManager;
window.PasswordGenerator = PasswordGenerator;
window.UI = UI;
window.Theme = Theme;
window.Toast = Toast;
window.Validation = Validation;
