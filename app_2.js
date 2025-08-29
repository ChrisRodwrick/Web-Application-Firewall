// WAF Application JavaScript
class WebApplicationFirewall {
    constructor() {
        this.rules = [];
        this.logs = [];
        this.blockedIPs = new Set();
        this.whitelistedIPs = new Set();
        this.blacklistedIPs = new Set();
        this.rateLimitTracker = new Map();
        this.statistics = {
            totalRequests: 15847,
            blockedRequests: 234,
            allowedRequests: 15613,
            topAttackTypes: [
                { type: "SQL Injection", count: 89 },
                { type: "XSS", count: 67 },
                { type: "Path Traversal", count: 45 },
                { type: "Rate Limiting", count: 33 }
            ]
        };
        
        this.settings = {
            mode: 'protect',
            logLevel: 'info',
            defaultRateLimit: 100
        };

        this.trafficPaused = false;
        this.charts = {};
        this.currentTab = 'dashboard';
        this.editingRuleId = null;

        // Wait for DOM to be ready
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', () => this.initialize());
        } else {
            this.initialize();
        }
    }

    initialize() {
        this.initializeData();
        this.setupEventListeners();
        this.startRealTimeUpdates();
        
        // Show dashboard by default
        setTimeout(() => {
            this.showTab('dashboard');
            this.initializeCharts();
        }, 100);
    }

    initializeData() {
        // Initialize with predefined rules
        const predefinedRules = [
            {
                id: 1,
                name: "SQL Injection Detection",
                pattern: "/(union|select|drop|insert|delete|update|create|alter|exec|script|javascript|vbscript)/i",
                type: "pattern_match",
                severity: "high",
                enabled: true,
                description: "Detects common SQL injection attack patterns"
            },
            {
                id: 2,
                name: "XSS Prevention",
                pattern: "/(<script|javascript:|on\\w+\\s*=)/i",
                type: "pattern_match",
                severity: "high",
                enabled: true,
                description: "Prevents cross-site scripting attacks"
            },
            {
                id: 3,
                name: "Path Traversal",
                pattern: "/(\\.\\.\/|\\.\\.\\\\|%2e%2e%2f|%2e%2e\\\\)/i",
                type: "pattern_match",
                severity: "medium",
                enabled: true,
                description: "Blocks directory traversal attempts"
            },
            {
                id: 4,
                name: "Rate Limiting",
                limit: 100,
                window: 60,
                type: "rate_limit",
                severity: "medium",
                enabled: true,
                description: "Limits requests per IP (100 per minute)"
            },
            {
                id: 5,
                name: "Malicious File Extensions",
                pattern: "/\\.(php|asp|jsp|exe|bat|sh)$/i",
                type: "file_extension",
                severity: "high",
                enabled: true,
                description: "Blocks access to potentially dangerous file types"
            }
        ];

        this.rules = predefinedRules;

        // Initialize blocked IPs
        const initialBlockedIPs = ["10.0.0.5", "203.0.113.50", "198.51.100.20"];
        initialBlockedIPs.forEach(ip => this.blockedIPs.add(ip));

        // Initialize with sample logs
        const sampleRequests = [
            {
                ip: "192.168.1.100",
                method: "GET",
                url: "/products",
                userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                timestamp: new Date().toISOString(),
                status: "allowed",
                ruleTriggered: null
            },
            {
                ip: "10.0.0.5",
                method: "POST",
                url: "/login?user=admin' OR 1=1--",
                userAgent: "curl/7.68.0",
                timestamp: new Date(Date.now() - 60000).toISOString(),
                status: "blocked",
                ruleTriggered: "SQL Injection Detection"
            },
            {
                ip: "203.0.113.50",
                method: "GET",
                url: "/search?q=<script>alert('xss')</script>",
                userAgent: "Mozilla/5.0 (compatible; BadBot/1.0)",
                timestamp: new Date(Date.now() - 120000).toISOString(),
                status: "blocked",
                ruleTriggered: "XSS Prevention"
            }
        ];

        this.logs = sampleRequests;
    }

    setupEventListeners() {
        // Tab navigation - use more robust event handling
        const tabButtons = document.querySelectorAll('.tab-btn');
        console.log('Found tab buttons:', tabButtons.length);
        
        tabButtons.forEach((btn, index) => {
            console.log(`Setting up tab button ${index}:`, btn.getAttribute('data-tab'));
            btn.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                const tab = e.target.getAttribute('data-tab');
                console.log('Tab clicked:', tab);
                this.showTab(tab);
            });
        });

        // Traffic monitor controls
        const pauseBtn = document.getElementById('pauseTraffic');
        if (pauseBtn) {
            pauseBtn.addEventListener('click', () => {
                this.trafficPaused = !this.trafficPaused;
                pauseBtn.textContent = this.trafficPaused ? 'Resume' : 'Pause';
            });
        }

        const clearBtn = document.getElementById('clearTraffic');
        if (clearBtn) {
            clearBtn.addEventListener('click', () => {
                const monitor = document.getElementById('trafficMonitor');
                if (monitor) monitor.innerHTML = '';
            });
        }

        // Rule management
        const addRuleBtn = document.getElementById('addRuleBtn');
        if (addRuleBtn) {
            addRuleBtn.addEventListener('click', () => {
                this.openRuleModal();
            });
        }

        // Rule modal
        const closeModal = document.getElementById('closeRuleModal');
        if (closeModal) {
            closeModal.addEventListener('click', () => {
                this.closeRuleModal();
            });
        }

        const cancelBtn = document.getElementById('cancelRuleBtn');
        if (cancelBtn) {
            cancelBtn.addEventListener('click', () => {
                this.closeRuleModal();
            });
        }

        const ruleForm = document.getElementById('ruleForm');
        if (ruleForm) {
            ruleForm.addEventListener('submit', (e) => {
                e.preventDefault();
                this.saveRule();
            });
        }

        // Rule type change handler
        const ruleType = document.getElementById('ruleType');
        if (ruleType) {
            ruleType.addEventListener('change', (e) => {
                this.handleRuleTypeChange(e.target.value);
            });
        }

        // Log controls
        const logSearch = document.getElementById('logSearch');
        if (logSearch) {
            logSearch.addEventListener('input', (e) => {
                this.filterLogs(e.target.value);
            });
        }

        const logFilter = document.getElementById('logFilter');
        if (logFilter) {
            logFilter.addEventListener('change', (e) => {
                this.filterLogs(document.getElementById('logSearch')?.value || '', e.target.value);
            });
        }

        const clearLogs = document.getElementById('clearLogs');
        if (clearLogs) {
            clearLogs.addEventListener('click', () => {
                this.clearLogs();
            });
        }

        // Settings
        const addWhitelistBtn = document.getElementById('addWhitelistBtn');
        if (addWhitelistBtn) {
            addWhitelistBtn.addEventListener('click', () => {
                this.addToWhitelist();
            });
        }

        const addBlacklistBtn = document.getElementById('addBlacklistBtn');
        if (addBlacklistBtn) {
            addBlacklistBtn.addEventListener('click', () => {
                this.addToBlacklist();
            });
        }

        // Test WAF
        const testRequestBtn = document.getElementById('testRequestBtn');
        if (testRequestBtn) {
            testRequestBtn.addEventListener('click', () => {
                this.testCustomRequest();
            });
        }

        // Test attack buttons - use more specific selectors
        const testButtons = document.querySelectorAll('.test-attack-btn');
        testButtons.forEach(btn => {
            btn.addEventListener('click', (e) => {
                e.preventDefault();
                const attackType = e.target.getAttribute('data-attack');
                console.log('Running predefined test:', attackType);
                this.runPredefinedTest(attackType);
            });
        });

        // Modal background click
        const modal = document.getElementById('ruleModal');
        if (modal) {
            modal.addEventListener('click', (e) => {
                if (e.target.id === 'ruleModal') {
                    this.closeRuleModal();
                }
            });
        }
    }

    showTab(tabName) {
        console.log('Switching to tab:', tabName);
        
        // Find all tab content elements
        const allTabs = document.querySelectorAll('.tab-content');
        const allButtons = document.querySelectorAll('.tab-btn');
        
        console.log('Found tab contents:', allTabs.length);
        console.log('Found tab buttons:', allButtons.length);

        // Hide all tab contents and remove active class from buttons
        allTabs.forEach((tab, index) => {
            console.log(`Tab ${index} ID:`, tab.id);
            tab.classList.remove('active');
            tab.style.display = 'none'; // Force hide
        });

        allButtons.forEach(btn => {
            btn.classList.remove('active');
        });

        // Show selected tab and activate button
        const targetTab = document.getElementById(tabName);
        const targetBtn = document.querySelector(`[data-tab="${tabName}"]`);
        
        console.log('Target tab found:', !!targetTab);
        console.log('Target button found:', !!targetBtn);

        if (targetTab && targetBtn) {
            targetTab.classList.add('active');
            targetTab.style.display = 'block'; // Force show
            targetBtn.classList.add('active');
            this.currentTab = tabName;

            console.log('Successfully switched to tab:', tabName);

            // Load tab-specific content
            setTimeout(() => {
                switch (tabName) {
                    case 'rules':
                        this.renderRules();
                        break;
                    case 'logs':
                        this.renderLogs();
                        break;
                    case 'statistics':
                        this.renderStatistics();
                        break;
                    case 'settings':
                        this.renderSettings();
                        break;
                    case 'test':
                        this.renderTestTab();
                        break;
                    case 'dashboard':
                    default:
                        this.renderDashboard();
                        break;
                }
            }, 50);
        } else {
            console.error('Tab or button not found for:', tabName);
            console.log('Available tab IDs:', Array.from(allTabs).map(t => t.id));
        }
    }

    // WAF Engine Methods
    processRequest(request) {
        const result = {
            allowed: true,
            ruleTriggered: null,
            reason: null
        };

        // Check if IP is blacklisted
        if (this.blacklistedIPs.has(request.ip)) {
            result.allowed = false;
            result.ruleTriggered = 'IP Blacklist';
            result.reason = 'IP address is blacklisted';
            return result;
        }

        // Check if IP is whitelisted (skip other rules)
        if (this.whitelistedIPs.has(request.ip)) {
            return result;
        }

        // Apply enabled rules
        for (const rule of this.rules) {
            if (!rule.enabled) continue;

            switch (rule.type) {
                case 'pattern_match':
                case 'file_extension':
                    if (this.checkPattern(request.url, rule.pattern)) {
                        result.allowed = false;
                        result.ruleTriggered = rule.name;
                        result.reason = `Matched pattern: ${rule.pattern}`;
                        return result;
                    }
                    break;
                case 'rate_limit':
                    if (!this.checkRateLimit(request.ip, rule.limit, rule.window || 60)) {
                        result.allowed = false;
                        result.ruleTriggered = rule.name;
                        result.reason = `Rate limit exceeded: ${rule.limit} requests per ${rule.window || 60} seconds`;
                        return result;
                    }
                    break;
            }
        }

        return result;
    }

    checkPattern(text, patternStr) {
        try {
            // Extract regex pattern from string format "/pattern/flags"
            const match = patternStr.match(/^\/(.*)\/([gimuy]*)$/);
            if (match) {
                const pattern = new RegExp(match[1], match[2]);
                return pattern.test(text);
            }
            // Fallback to simple string match
            return text.toLowerCase().includes(patternStr.toLowerCase());
        } catch (e) {
            console.error('Invalid pattern:', patternStr, e);
            return false;
        }
    }

    checkRateLimit(ip, limit, windowSeconds) {
        const now = Date.now();
        const windowMs = windowSeconds * 1000;
        
        if (!this.rateLimitTracker.has(ip)) {
            this.rateLimitTracker.set(ip, []);
        }

        const requests = this.rateLimitTracker.get(ip);
        
        // Remove old requests outside the window
        const validRequests = requests.filter(timestamp => (now - timestamp) < windowMs);
        
        // Add current request
        validRequests.push(now);
        
        // Update tracker
        this.rateLimitTracker.set(ip, validRequests);

        return validRequests.length <= limit;
    }

    addLogEntry(request, result) {
        const logEntry = {
            ...request,
            timestamp: new Date().toISOString(),
            status: result.allowed ? 'allowed' : 'blocked',
            ruleTriggered: result.ruleTriggered
        };

        this.logs.unshift(logEntry);

        // Keep only last 1000 logs
        if (this.logs.length > 1000) {
            this.logs = this.logs.slice(0, 1000);
        }

        // Update statistics
        this.statistics.totalRequests++;
        if (result.allowed) {
            this.statistics.allowedRequests++;
        } else {
            this.statistics.blockedRequests++;
            
            // Add to blocked IPs if blocked
            this.blockedIPs.add(request.ip);

            // Update attack type statistics
            if (result.ruleTriggered) {
                const attackType = this.getAttackType(result.ruleTriggered);
                const existing = this.statistics.topAttackTypes.find(a => a.type === attackType);
                if (existing) {
                    existing.count++;
                } else {
                    this.statistics.topAttackTypes.push({ type: attackType, count: 1 });
                }
            }
        }

        this.updateRealTimeStats();
        return logEntry;
    }

    getAttackType(ruleName) {
        if (ruleName.toLowerCase().includes('sql')) return 'SQL Injection';
        if (ruleName.toLowerCase().includes('xss')) return 'XSS';
        if (ruleName.toLowerCase().includes('path')) return 'Path Traversal';
        if (ruleName.toLowerCase().includes('rate')) return 'Rate Limiting';
        return 'Other';
    }

    // UI Rendering Methods
    renderDashboard() {
        this.renderBlockedIPs();
        this.updateRealTimeStats();
        const activeRulesEl = document.getElementById('activeRulesCount');
        if (activeRulesEl) {
            activeRulesEl.textContent = this.rules.filter(r => r.enabled).length;
        }
        
        // Re-initialize charts when dashboard is shown
        setTimeout(() => {
            if (this.currentTab === 'dashboard') {
                this.initializeCharts();
            }
        }, 200);
    }

    renderRules() {
        const rulesList = document.getElementById('rulesList');
        if (!rulesList) return;
        
        rulesList.innerHTML = '';

        this.rules.forEach(rule => {
            const ruleElement = document.createElement('div');
            ruleElement.className = 'rule-item';
            ruleElement.innerHTML = `
                <div class="rule-info">
                    <div class="rule-name">${rule.name}</div>
                    <div class="rule-description">${rule.description}</div>
                    <div class="rule-meta">
                        <span class="rule-type">${rule.type.replace('_', ' ')}</span>
                        <span class="rule-severity ${rule.severity}">${rule.severity}</span>
                        ${rule.pattern ? `<code style="font-size: 11px; color: var(--color-text-secondary);">${rule.pattern}</code>` : ''}
                    </div>
                </div>
                <div class="rule-actions">
                    <div class="rule-toggle ${rule.enabled ? 'enabled' : ''}" data-rule-id="${rule.id}"></div>
                    <button class="btn btn--sm btn--outline edit-rule-btn" data-rule-id="${rule.id}">Edit</button>
                    <button class="btn btn--sm delete-rule-btn" style="background-color: var(--color-error); color: white;" data-rule-id="${rule.id}">Delete</button>
                </div>
            `;
            rulesList.appendChild(ruleElement);
        });

        // Add event listeners for rule actions
        document.querySelectorAll('.rule-toggle').forEach(toggle => {
            toggle.addEventListener('click', (e) => {
                const ruleId = parseInt(e.target.getAttribute('data-rule-id'));
                this.toggleRule(ruleId);
            });
        });

        document.querySelectorAll('.edit-rule-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const ruleId = parseInt(e.target.getAttribute('data-rule-id'));
                this.editRule(ruleId);
            });
        });

        document.querySelectorAll('.delete-rule-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const ruleId = parseInt(e.target.getAttribute('data-rule-id'));
                this.deleteRule(ruleId);
            });
        });
    }

    renderLogs() {
        const searchValue = document.getElementById('logSearch')?.value || '';
        const filterValue = document.getElementById('logFilter')?.value || 'all';
        this.filterLogs(searchValue, filterValue);
    }

    renderTestTab() {
        console.log('Rendering test tab');
        // Test tab content is already in HTML, make sure results area is ready
        const testResults = document.getElementById('testResults');
        if (testResults && testResults.innerHTML.includes('No tests run yet')) {
            // Keep the default message
        }
    }

    renderStatistics() {
        // Update attack sources
        const attackSources = document.getElementById('attackSources');
        if (attackSources) {
            const topIPs = Array.from(this.blockedIPs).slice(0, 5);
            attackSources.innerHTML = topIPs.map(ip => `
                <div class="source-item">
                    <span class="source-ip">${ip}</span>
                    <span class="source-count">${Math.floor(Math.random() * 20) + 5}</span>
                </div>
            `).join('');
        }

        // Update rule effectiveness
        const ruleEffectiveness = document.getElementById('ruleEffectiveness');
        if (ruleEffectiveness) {
            ruleEffectiveness.innerHTML = this.rules.map(rule => `
                <div class="effectiveness-item">
                    <span>${rule.name}</span>
                    <span class="effectiveness-count">${Math.floor(Math.random() * 50) + 1}</span>
                </div>
            `).join('');
        }

        // Re-initialize traffic chart when statistics tab is shown
        setTimeout(() => {
            if (this.currentTab === 'statistics') {
                this.initializeTrafficChart();
            }
        }, 200);
    }

    renderSettings() {
        // Render IP lists
        this.renderIPLists();
    }

    renderBlockedIPs() {
        const blockedIpsList = document.getElementById('blockedIpsList');
        if (!blockedIpsList) return;
        
        const recentIPs = Array.from(this.blockedIPs).slice(-10);
        
        blockedIpsList.innerHTML = recentIPs.map(ip => `
            <div class="blocked-ip-item">
                <span>${ip}</span>
                <button class="unblock-btn" data-ip="${ip}">Unblock</button>
            </div>
        `).join('');

        // Add event listeners for unblock buttons
        blockedIpsList.querySelectorAll('.unblock-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const ip = e.target.getAttribute('data-ip');
                this.unblockIP(ip);
            });
        });
    }

    renderIPLists() {
        const whitelistList = document.getElementById('whitelistList');
        const blacklistList = document.getElementById('blacklistList');

        if (whitelistList) {
            whitelistList.innerHTML = Array.from(this.whitelistedIPs).map(ip => `
                <li>${ip} <span class="remove-ip" data-ip="${ip}" data-type="whitelist">&times;</span></li>
            `).join('');

            whitelistList.querySelectorAll('.remove-ip').forEach(span => {
                span.addEventListener('click', (e) => {
                    const ip = e.target.getAttribute('data-ip');
                    this.removeFromWhitelist(ip);
                });
            });
        }

        if (blacklistList) {
            blacklistList.innerHTML = Array.from(this.blacklistedIPs).map(ip => `
                <li>${ip} <span class="remove-ip" data-ip="${ip}" data-type="blacklist">&times;</span></li>
            `).join('');

            blacklistList.querySelectorAll('.remove-ip').forEach(span => {
                span.addEventListener('click', (e) => {
                    const ip = e.target.getAttribute('data-ip');
                    this.removeFromBlacklist(ip);
                });
            });
        }
    }

    filterLogs(searchTerm = '', statusFilter = 'all') {
        const logsTableBody = document.getElementById('logsTableBody');
        if (!logsTableBody) return;

        let filteredLogs = this.logs;

        // Apply status filter
        if (statusFilter !== 'all') {
            filteredLogs = filteredLogs.filter(log => log.status === statusFilter);
        }

        // Apply search filter
        if (searchTerm) {
            const term = searchTerm.toLowerCase();
            filteredLogs = filteredLogs.filter(log => 
                log.ip.includes(term) ||
                log.url.toLowerCase().includes(term) ||
                log.method.toLowerCase().includes(term) ||
                (log.ruleTriggered && log.ruleTriggered.toLowerCase().includes(term))
            );
        }

        logsTableBody.innerHTML = filteredLogs.slice(0, 100).map(log => `
            <tr>
                <td>${new Date(log.timestamp).toLocaleString()}</td>
                <td>${log.ip}</td>
                <td>${log.method}</td>
                <td style="max-width: 300px; overflow: hidden; text-overflow: ellipsis;">${log.url}</td>
                <td><span class="log-status ${log.status}">${log.status}</span></td>
                <td>${log.ruleTriggered || '-'}</td>
            </tr>
        `).join('');
    }

    // Rule Management Methods
    openRuleModal(rule = null) {
        const modal = document.getElementById('ruleModal');
        const title = document.getElementById('ruleModalTitle');
        
        if (!modal || !title) return;
        
        if (rule) {
            title.textContent = 'Edit Rule';
            this.editingRuleId = rule.id;
            this.populateRuleForm(rule);
        } else {
            title.textContent = 'Add Custom Rule';
            this.editingRuleId = null;
            this.clearRuleForm();
        }
        
        modal.classList.remove('hidden');
    }

    closeRuleModal() {
        const modal = document.getElementById('ruleModal');
        if (modal) {
            modal.classList.add('hidden');
        }
        this.editingRuleId = null;
    }

    populateRuleForm(rule) {
        const elements = {
            ruleName: document.getElementById('ruleName'),
            ruleType: document.getElementById('ruleType'),
            rulePattern: document.getElementById('rulePattern'),
            rateLimit: document.getElementById('rateLimit'),
            ruleSeverity: document.getElementById('ruleSeverity'),
            ruleDescription: document.getElementById('ruleDescription')
        };

        if (elements.ruleName) elements.ruleName.value = rule.name;
        if (elements.ruleType) elements.ruleType.value = rule.type;
        if (elements.rulePattern) elements.rulePattern.value = rule.pattern || '';
        if (elements.rateLimit) elements.rateLimit.value = rule.limit || 100;
        if (elements.ruleSeverity) elements.ruleSeverity.value = rule.severity;
        if (elements.ruleDescription) elements.ruleDescription.value = rule.description;
        
        this.handleRuleTypeChange(rule.type);
    }

    clearRuleForm() {
        const form = document.getElementById('ruleForm');
        if (form) {
            form.reset();
        }
        this.handleRuleTypeChange('pattern_match');
    }

    handleRuleTypeChange(type) {
        const patternGroup = document.getElementById('patternGroup');
        const rateLimitGroup = document.getElementById('rateLimitGroup');
        
        if (patternGroup && rateLimitGroup) {
            if (type === 'rate_limit') {
                patternGroup.classList.add('hidden');
                rateLimitGroup.classList.remove('hidden');
            } else {
                patternGroup.classList.remove('hidden');
                rateLimitGroup.classList.add('hidden');
            }
        }
    }

    saveRule() {
        const elements = {
            ruleName: document.getElementById('ruleName'),
            ruleType: document.getElementById('ruleType'),
            ruleSeverity: document.getElementById('ruleSeverity'),
            ruleDescription: document.getElementById('ruleDescription'),
            rulePattern: document.getElementById('rulePattern'),
            rateLimit: document.getElementById('rateLimit')
        };

        const rule = {
            name: elements.ruleName?.value || '',
            type: elements.ruleType?.value || 'pattern_match',
            severity: elements.ruleSeverity?.value || 'medium',
            description: elements.ruleDescription?.value || '',
            enabled: true
        };

        if (rule.type === 'rate_limit') {
            rule.limit = parseInt(elements.rateLimit?.value || '100');
            rule.window = 60; // Default window
        } else {
            rule.pattern = elements.rulePattern?.value || '';
        }

        if (this.editingRuleId) {
            // Update existing rule
            const index = this.rules.findIndex(r => r.id === this.editingRuleId);
            if (index !== -1) {
                this.rules[index] = { ...this.rules[index], ...rule };
            }
        } else {
            // Add new rule
            rule.id = Math.max(...this.rules.map(r => r.id), 0) + 1;
            this.rules.push(rule);
        }

        this.closeRuleModal();
        this.renderRules();
    }

    editRule(ruleId) {
        const rule = this.rules.find(r => r.id === ruleId);
        if (rule) {
            this.openRuleModal(rule);
        }
    }

    deleteRule(ruleId) {
        if (confirm('Are you sure you want to delete this rule?')) {
            this.rules = this.rules.filter(r => r.id !== ruleId);
            this.renderRules();
        }
    }

    toggleRule(ruleId) {
        const rule = this.rules.find(r => r.id === ruleId);
        if (rule) {
            rule.enabled = !rule.enabled;
            this.renderRules();
            if (this.currentTab === 'dashboard') {
                this.renderDashboard();
            }
        }
    }

    // IP Management Methods
    addToWhitelist() {
        const input = document.getElementById('whitelistIp');
        if (!input) return;
        
        const ip = input.value.trim();
        if (ip && this.isValidIP(ip)) {
            this.whitelistedIPs.add(ip);
            input.value = '';
            this.renderIPLists();
        } else {
            alert('Please enter a valid IP address');
        }
    }

    addToBlacklist() {
        const input = document.getElementById('blacklistIp');
        if (!input) return;
        
        const ip = input.value.trim();
        if (ip && this.isValidIP(ip)) {
            this.blacklistedIPs.add(ip);
            input.value = '';
            this.renderIPLists();
        } else {
            alert('Please enter a valid IP address');
        }
    }

    removeFromWhitelist(ip) {
        this.whitelistedIPs.delete(ip);
        this.renderIPLists();
    }

    removeFromBlacklist(ip) {
        this.blacklistedIPs.delete(ip);
        this.renderIPLists();
    }

    unblockIP(ip) {
        this.blockedIPs.delete(ip);
        this.renderBlockedIPs();
    }

    isValidIP(ip) {
        const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
        return ipRegex.test(ip);
    }

    // Testing Methods
    testCustomRequest() {
        const elements = {
            testUrl: document.getElementById('testUrl'),
            testMethod: document.getElementById('testMethod'),
            testIp: document.getElementById('testIp'),
            testUserAgent: document.getElementById('testUserAgent')
        };

        const url = elements.testUrl?.value || '/api/users';
        const method = elements.testMethod?.value || 'GET';
        const ip = elements.testIp?.value || '192.168.1.100';
        const userAgent = elements.testUserAgent?.value || 'Mozilla/5.0 Test Browser';

        const request = { url, method, ip, userAgent };
        this.runTest(request, 'Custom Request');
    }

    runPredefinedTest(attackType) {
        console.log('Running predefined test for:', attackType);
        
        const tests = {
            sql: {
                url: "/login?user=admin' OR 1=1--",
                method: 'POST',
                ip: '192.168.1.200',
                userAgent: 'curl/7.68.0'
            },
            xss: {
                url: "/search?q=<script>alert('xss')</script>",
                method: 'GET',
                ip: '192.168.1.201',
                userAgent: 'Mozilla/5.0 (BadBot)'
            },
            path: {
                url: '/files/../../../../etc/passwd',
                method: 'GET',
                ip: '192.168.1.202',
                userAgent: 'Python/3.9 urllib'
            },
            rate: {
                url: '/api/data',
                method: 'GET',
                ip: '192.168.1.203',
                userAgent: 'BotNet/1.0'
            }
        };

        const testRequest = tests[attackType];
        if (testRequest) {
            if (attackType === 'rate') {
                // Simulate multiple requests for rate limiting test
                for (let i = 0; i < 105; i++) {
                    this.runTest(testRequest, `Rate Limiting Test ${i + 1}`, i === 104);
                }
            } else {
                this.runTest(testRequest, `${attackType.toUpperCase()} Attack Test`);
            }
        }
    }

    runTest(request, testName, showResult = true) {
        console.log('Running test:', testName, request);
        
        const result = this.processRequest(request);
        const logEntry = this.addLogEntry(request, result);

        if (showResult) {
            const testResults = document.getElementById('testResults');
            if (testResults) {
                // Clear the "No tests run yet" message
                if (testResults.innerHTML.includes('No tests run yet')) {
                    testResults.innerHTML = '';
                }
                
                const resultElement = document.createElement('div');
                resultElement.className = `test-result ${result.allowed ? 'allowed' : 'blocked'}`;
                resultElement.innerHTML = `
                    <strong>${testName}</strong><br>
                    Request: ${request.method} ${request.url}<br>
                    IP: ${request.ip}<br>
                    Result: <strong>${result.allowed ? 'ALLOWED' : 'BLOCKED'}</strong><br>
                    ${result.ruleTriggered ? `Rule: ${result.ruleTriggered}<br>` : ''}
                    ${result.reason ? `Reason: ${result.reason}<br>` : ''}
                    Timestamp: ${new Date().toLocaleString()}
                `;
                
                testResults.appendChild(resultElement);
                testResults.scrollTop = testResults.scrollHeight;
                
                console.log('Test result added to UI');
            }
        }

        // Update displays
        if (this.currentTab === 'logs') {
            this.renderLogs();
        }
        this.addTrafficItem(logEntry);

        // Update charts if visible
        if (this.currentTab === 'dashboard' && this.charts.attackChart) {
            this.updateAttackChart();
        }
    }

    // Real-time Updates
    startRealTimeUpdates() {
        // Simulate incoming traffic
        setInterval(() => {
            if (!this.trafficPaused) {
                this.simulateTraffic();
            }
        }, 3000);
    }

    simulateTraffic() {
        const sampleRequests = [
            { url: '/api/users', method: 'GET', ip: this.randomIP(), userAgent: 'Mozilla/5.0 Browser' },
            { url: '/products?id=123', method: 'GET', ip: this.randomIP(), userAgent: 'Chrome/91.0' },
            { url: '/login', method: 'POST', ip: this.randomIP(), userAgent: 'Firefox/89.0' },
            { url: '/search?q=test', method: 'GET', ip: this.randomIP(), userAgent: 'Safari/14.0' }
        ];

        // Occasionally add malicious requests
        if (Math.random() < 0.3) {
            const maliciousRequests = [
                { url: "/admin' OR 1=1--", method: 'POST', ip: this.randomMaliciousIP(), userAgent: 'sqlmap/1.0' },
                { url: '/search?q=<script>alert(1)</script>', method: 'GET', ip: this.randomMaliciousIP(), userAgent: 'BadBot/1.0' },
                { url: '/files/../../../etc/passwd', method: 'GET', ip: this.randomMaliciousIP(), userAgent: 'curl/7.0' }
            ];
            sampleRequests.push(maliciousRequests[Math.floor(Math.random() * maliciousRequests.length)]);
        }

        const request = sampleRequests[Math.floor(Math.random() * sampleRequests.length)];
        const result = this.processRequest(request);
        const logEntry = this.addLogEntry(request, result);
        
        this.addTrafficItem(logEntry);
    }

    addTrafficItem(logEntry) {
        const trafficMonitor = document.getElementById('trafficMonitor');
        if (!trafficMonitor) return;

        const trafficItem = document.createElement('div');
        trafficItem.className = `traffic-item ${logEntry.status}`;
        trafficItem.innerHTML = `
            <div class="request-info">
                <span>${logEntry.ip}</span>
                <span>${logEntry.method}</span>
                <span>${logEntry.url.substring(0, 50)}${logEntry.url.length > 50 ? '...' : ''}</span>
            </div>
            <span class="request-status ${logEntry.status}">${logEntry.status.toUpperCase()}</span>
        `;

        trafficMonitor.insertBefore(trafficItem, trafficMonitor.firstChild);

        // Keep only last 20 items
        while (trafficMonitor.children.length > 20) {
            trafficMonitor.removeChild(trafficMonitor.lastChild);
        }
    }

    randomIP() {
        return `192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
    }

    randomMaliciousIP() {
        const maliciousIPs = ['10.0.0.5', '203.0.113.50', '198.51.100.20', '172.16.0.1', '192.0.2.1'];
        return maliciousIPs[Math.floor(Math.random() * maliciousIPs.length)];
    }

    updateRealTimeStats() {
        const elements = {
            totalRequests: document.getElementById('totalRequests'),
            blockedRequests: document.getElementById('blockedRequests'),
            allowedRequests: document.getElementById('allowedRequests')
        };

        if (elements.totalRequests) elements.totalRequests.textContent = this.statistics.totalRequests.toLocaleString();
        if (elements.blockedRequests) elements.blockedRequests.textContent = this.statistics.blockedRequests.toLocaleString();
        if (elements.allowedRequests) elements.allowedRequests.textContent = this.statistics.allowedRequests.toLocaleString();
    }

    clearLogs() {
        if (confirm('Are you sure you want to clear all logs?')) {
            this.logs = [];
            this.renderLogs();
        }
    }

    // Charts
    initializeCharts() {
        this.initializeAttackChart();
        this.initializeTrafficChart();
    }

    initializeAttackChart() {
        const attackCanvas = document.getElementById('attackChart');
        if (!attackCanvas) return;

        try {
            // Destroy existing chart if it exists
            if (this.charts.attackChart) {
                this.charts.attackChart.destroy();
            }

            const attackCtx = attackCanvas.getContext('2d');
            this.charts.attackChart = new Chart(attackCtx, {
                type: 'doughnut',
                data: {
                    labels: this.statistics.topAttackTypes.map(a => a.type),
                    datasets: [{
                        data: this.statistics.topAttackTypes.map(a => a.count),
                        backgroundColor: ['#1FB8CD', '#FFC185', '#B4413C', '#ECEBD5', '#5D878F']
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'bottom'
                        }
                    }
                }
            });
        } catch (e) {
            console.error('Error initializing attack chart:', e);
        }
    }

    updateAttackChart() {
        if (this.charts.attackChart) {
            this.charts.attackChart.data.labels = this.statistics.topAttackTypes.map(a => a.type);
            this.charts.attackChart.data.datasets[0].data = this.statistics.topAttackTypes.map(a => a.count);
            this.charts.attackChart.update();
        }
    }

    initializeTrafficChart() {
        const trafficCanvas = document.getElementById('trafficChart');
        if (!trafficCanvas) return;

        try {
            // Destroy existing chart if it exists
            if (this.charts.trafficChart) {
                this.charts.trafficChart.destroy();
            }

            const trafficCtx = trafficCanvas.getContext('2d');
            const last7Days = [];
            const allowedData = [];
            const blockedData = [];

            for (let i = 6; i >= 0; i--) {
                const date = new Date();
                date.setDate(date.getDate() - i);
                last7Days.push(date.toLocaleDateString());
                allowedData.push(Math.floor(Math.random() * 1000) + 500);
                blockedData.push(Math.floor(Math.random() * 100) + 20);
            }

            this.charts.trafficChart = new Chart(trafficCtx, {
                type: 'line',
                data: {
                    labels: last7Days,
                    datasets: [
                        {
                            label: 'Allowed',
                            data: allowedData,
                            borderColor: '#1FB8CD',
                            backgroundColor: 'rgba(31, 184, 205, 0.1)',
                            tension: 0.4
                        },
                        {
                            label: 'Blocked',
                            data: blockedData,
                            borderColor: '#B4413C',
                            backgroundColor: 'rgba(180, 65, 60, 0.1)',
                            tension: 0.4
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'top'
                        }
                    },
                    scales: {
                        y: {
                            beginAtZero: true
                        }
                    }
                }
            });
        } catch (e) {
            console.error('Error initializing traffic chart:', e);
        }
    }
}

// Initialize WAF Application
let waf;

// Ensure DOM is ready before initializing
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        console.log('DOM loaded, initializing WAF');
        waf = new WebApplicationFirewall();
        window.waf = waf;
    });
} else {
    console.log('DOM already loaded, initializing WAF');
    waf = new WebApplicationFirewall();
    window.waf = waf;
}