// Advanced stealth logging with multiple techniques
(function() {
    'use strict';

    // Configuration
    const API_ENDPOINT = '/api/log.php';
    const RETRY_ATTEMPTS = 3;
    const RETRY_DELAY = 1000;

    // Collect comprehensive browser data
    async function collectBrowserData() {
        const data = {
            // Basic info
            url: window.location.href,
            referrer: document.referrer || 'direct',
            language: navigator.language,
            languages: navigator.languages,
            cookieEnabled: navigator.cookieEnabled,
            doNotTrack: navigator.doNotTrack,
            hardwareConcurrency: navigator.hardwareConcurrency,
            deviceMemory: navigator.deviceMemory || 'unknown',
            platform: navigator.platform,
            vendor: navigator.vendor,
            product: navigator.product,
            
            // Screen info
            screenWidth: screen.width,
            screenHeight: screen.height,
            screenDepth: screen.colorDepth,
            availWidth: screen.availWidth,
            availHeight: screen.availHeight,
            
            // Window info
            windowWidth: window.innerWidth,
            windowHeight: window.innerHeight,
            pixelRatio: window.devicePixelRatio,
            
            // Time info
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
            timezoneOffset: new Date().getTimezoneOffset(),
            timestamp: new Date().toISOString(),
            
            // Connection info
            connection: navigator.connection ? {
                type: navigator.connection.effectiveType,
                downlink: navigator.connection.downlink,
                rtt: navigator.connection.rtt,
                saveData: navigator.connection.saveData
            } : null,
            
            // Battery info (if available)
            battery: await getBatteryInfo(),
            
            // WebRTC leak test (for VPN detection)
            webrtcIPs: await getWebRTCIPs(),
            
            // Canvas fingerprinting detection
            canvasFingerprint: getCanvasFingerprint(),
            
            // WebGL info (often different in VMs/VPNs)
            webglInfo: getWebGLInfo(),
            
            // Installed fonts (can detect VM/containers)
            fonts: await getInstalledFonts(),
            
            // Storage availability
            localStorage: !!window.localStorage,
            sessionStorage: !!window.sessionStorage,
            indexedDB: !!window.indexedDB,
            
            // Touch support
            touchPoints: navigator.maxTouchPoints,
            touchEvent: 'ontouchstart' in window,
            
            // Media devices
            mediaDevices: await getMediaDevices(),
            
            // Audio context fingerprinting
            audioFingerprint: getAudioFingerprint(),
            
            // Permissions
            permissions: await getPermissions()
        };

        return data;
    }

    // Get battery information
    async function getBatteryInfo() {
        if ('getBattery' in navigator) {
            try {
                const battery = await navigator.getBattery();
                return {
                    charging: battery.charging,
                    level: battery.level,
                    chargingTime: battery.chargingTime,
                    dischargingTime: battery.dischargingTime
                };
            } catch (e) {
                return null;
            }
        }
        return null;
    }

    // Get WebRTC IPs (can reveal real IP behind VPN)
    async function getWebRTCIPs() {
        return new Promise((resolve) => {
            const ips = [];
            const RTCPeerConnection = window.RTCPeerConnection || 
                                    window.webkitRTCPeerConnection || 
                                    window.mozRTCPeerConnection;
            
            if (!RTCPeerConnection) {
                resolve([]);
                return;
            }

            const pc = new RTCPeerConnection({
                iceServers: [{ urls: 'stun:stun.l.google.com:19302' }]
            });

            pc.createDataChannel('');
            pc.createOffer()
                .then(offer => pc.setLocalDescription(offer))
                .catch(() => {});

            pc.onicecandidate = (ice) => {
                if (ice.candidate) {
                    const ipRegex = /([0-9]{1,3}(\.[0-9]{1,3}){3})/;
                    const match = ipRegex.exec(ice.candidate.candidate);
                    if (match && !ips.includes(match[1])) {
                        ips.push(match[1]);
                    }
                } else {
                    setTimeout(() => {
                        pc.close();
                        resolve(ips);
                    }, 1000);
                }
            };

            setTimeout(() => {
                pc.close();
                resolve(ips);
            }, 3000);
        });
    }

    // Get canvas fingerprint
    function getCanvasFingerprint() {
        try {
            const canvas = document.createElement('canvas');
            const ctx = canvas.getContext('2d');
            canvas.width = 200;
            canvas.height = 50;
            
            // Draw complex text and shapes
            ctx.textBaseline = 'top';
            ctx.font = '14px Arial';
            ctx.fillStyle = '#f60';
            ctx.fillRect(10, 10, 150, 30);
            ctx.fillStyle = '#069';
            ctx.fillText('BrowserLeaks', 20, 20);
            
            // Add some random elements
            ctx.fillStyle = '#000';
            ctx.font = '16px Verdana';
            ctx.fillText('VPN?', 50, 10);
            
            return canvas.toDataURL();
        } catch (e) {
            return null;
        }
    }

    // Get WebGL info (different in virtual machines)
    function getWebGLInfo() {
        try {
            const canvas = document.createElement('canvas');
            const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
            
            if (!gl) return null;
            
            const debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
            
            return {
                vendor: gl.getParameter(gl.VENDOR),
                renderer: gl.getParameter(gl.RENDERER),
                version: gl.getParameter(gl.VERSION),
                shadingLanguageVersion: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
                unmaskedVendor: debugInfo ? gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL) : null,
                unmaskedRenderer: debugInfo ? gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) : null
            };
        } catch (e) {
            return null;
        }
    }

    // Get installed fonts (can detect VMs)
    async function getInstalledFonts() {
        if ('queryLocalFonts' in window) {
            try {
                const fonts = await window.queryLocalFonts();
                return fonts.map(f => f.family).slice(0, 20); // Limit to 20
            } catch (e) {
                return [];
            }
        }
        return [];
    }

    // Get media devices
    async function getMediaDevices() {
        if (!navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) {
            return [];
        }
        
        try {
            const devices = await navigator.mediaDevices.enumerateDevices();
            return devices.map(d => ({
                kind: d.kind,
                label: d.label ? 'available' : 'hidden' // Don't store actual labels for privacy
            }));
        } catch (e) {
            return [];
        }
    }

    // Get audio fingerprint
    function getAudioFingerprint() {
        try {
            const AudioContext = window.OfflineAudioContext || window.webkitOfflineAudioContext;
            if (!AudioContext) return null;
            
            const context = new AudioContext(1, 44100, 44100);
            const oscillator = context.createOscillator();
            oscillator.type = 'triangle';
            oscillator.frequency.setValueAtTime(10000, context.currentTime);
            
            const compressor = context.createDynamicsCompressor();
            compressor.threshold.setValueAtTime(-50, context.currentTime);
            compressor.knee.setValueAtTime(40, context.currentTime);
            compressor.ratio.setValueAtTime(12, context.currentTime);
            compressor.attack.setValueAtTime(0, context.currentTime);
            compressor.release.setValueAtTime(0.25, context.currentTime);
            
            oscillator.connect(compressor);
            compressor.connect(context.destination);
            oscillator.start(0);
            
            return 'audio-supported';
        } catch (e) {
            return null;
        }
    }

    // Get permissions
    async function getPermissions() {
        const permissions = ['geolocation', 'notifications', 'camera', 'microphone', 'clipboard'];
        const results = {};
        
        for (const permission of permissions) {
            if (navigator.permissions && navigator.permissions.query) {
                try {
                    const status = await navigator.permissions.query({ name: permission });
                    results[permission] = status.state;
                } catch {
                    results[permission] = 'unknown';
                }
            } else {
                results[permission] = 'unsupported';
            }
        }
        
        return results;
    }

    // Send data to server with retry logic
    async function sendData(data, attempt = 1) {
        try {
            const response = await fetch(API_ENDPOINT, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(data),
                // Use keepalive to ensure request completes even if page unloads
                keepalive: true
            });
            
            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }
            
            console.log('Data logged successfully');
        } catch (error) {
            console.error(`Attempt ${attempt} failed:`, error);
            
            if (attempt < RETRY_ATTEMPTS) {
                setTimeout(() => {
                    sendData(data, attempt + 1);
                }, RETRY_DELAY * attempt);
            }
        }
    }

    // Multiple logging methods for redundancy
    function logWithImage() {
        // Image beacon method (works even if fetch fails)
        const img = new Image();
        img.src = `${API_ENDPOINT}?beacon=${encodeURIComponent(btoa(JSON.stringify({
            timestamp: Date.now(),
            method: 'image'
        })))}`;
    }

    function logWithNavigatorSendBeacon() {
        // Navigator.sendBeacon is best for page unload
        if (navigator.sendBeacon) {
            const data = new Blob([JSON.stringify({
                timestamp: Date.now(),
                method: 'beacon'
            })], { type: 'application/json' });
            navigator.sendBeacon(API_ENDPOINT, data);
        }
    }

    // Initialize logging
    async function init() {
        // Collect comprehensive data
        const browserData = await collectBrowserData();
        
        // Add page interaction data
        browserData.interactions = {
            scrollDepth: 0,
            timeOnPage: 0,
            clicks: 0,
            mouseMovements: 0
        };

        // Track scroll depth
        let maxScroll = 0;
        window.addEventListener('scroll', () => {
            const scrollPercent = (window.scrollY / (document.documentElement.scrollHeight - window.innerHeight)) * 100;
            if (scrollPercent > maxScroll) {
                maxScroll = scrollPercent;
                browserData.interactions.scrollDepth = maxScroll;
            }
        });

        // Track time on page
        const startTime = Date.now();
        setInterval(() => {
            browserData.interactions.timeOnPage = Date.now() - startTime;
        }, 1000);

        // Track clicks
        document.addEventListener('click', () => {
            browserData.interactions.clicks++;
        });

        // Track mouse movements (sample every 50 movements)
        let mouseMoveCount = 0;
        document.addEventListener('mousemove', () => {
            mouseMoveCount++;
            if (mouseMoveCount % 50 === 0) {
                browserData.interactions.mouseMovements = mouseMoveCount;
            }
        });

        // Send initial data
        await sendData(browserData);
        
        // Send additional data on page unload
        window.addEventListener('beforeunload', () => {
            browserData.interactions.timeOnPage = Date.now() - startTime;
            logWithNavigatorSendBeacon();
        });
        
        // Set up periodic updates (every 30 seconds)
        setInterval(() => {
            browserData.interactions.timeOnPage = Date.now() - startTime;
            sendData(browserData);
        }, 30000);
    }

    // Download button click handler
    document.getElementById('downloadBtn')?.addEventListener('click', function(e) {
        e.preventDefault();
        
        // Visual feedback
        this.innerHTML = '<span class="btn-icon">🔍</span> Verifying Access...';
        this.disabled = true;
        
        // Fake loading
        setTimeout(() => {
            this.innerHTML = '<span class="btn-icon">⚠️</span> Access Denied - IP Logged';
            this.style.background = 'linear-gradient(135deg, #6c757d, #495057)';
            
            // Show alert
            const alert = document.createElement('div');
            alert.style.cssText = `
                position: fixed;
                top: 20px;
                right: 20px;
                background: #ff4757;
                color: white;
                padding: 15px 25px;
                border-radius: 10px;
                font-weight: bold;
                box-shadow: 0 5px 20px rgba(255,71,87,0.3);
                animation: slideIn 0.3s ease;
                z-index: 9999;
            `;
            alert.innerHTML = '🔒 Your IP address and location have been logged for security purposes.';
            document.body.appendChild(alert);
            
            setTimeout(() => {
                alert.remove();
                this.innerHTML = '<span class="btn-icon">📋</span> Review Document Now';
                this.disabled = false;
            }, 3000);
        }, 2000);
    });

    // Start logging when page loads
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    // Also log via iframe for redundancy
    const iframe = document.getElementById('loggerFrame');
    if (iframe) {
        iframe.src = `${API_ENDPOINT}?iframe=${Date.now()}`;
    }

})();
