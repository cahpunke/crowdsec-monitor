/**
 * UPGRIPNK Aegis Cyber Threat Map Engine
 * Adopting SelfThreatMap (https://github.com/s3lfcod3r/selfthreatmap)
 * D3 Natural Earth 1 Projection + 60 FPS Canvas Ballistic Trajectories
 * Target Beacon: UPGRIPNK Central SOC (Pontianak, Indonesia - 109.3425°E, -0.0263°S)
 */

(function (window) {
    'use strict';

    // Target SOC: Pontianak, Indonesia
    const TARGET_SOC = {
        name: "UPGRIPNK Central SOC",
        city: "Pontianak",
        country: "Indonesia",
        lat: -0.0263,
        lon: 109.3425
    };

    // Color definitions
    const COLOR_PALETTE = {
        sea: "#040915",
        land: "#0d1829",
        landBorder: "#00e5c8",
        grid: "rgba(0, 229, 200, 0.08)",
        targetBeacon: "#00f0ff",
        targetGlow: "rgba(0, 240, 255, 0.4)",
        attackerOrigin: "#f43f5e",
        attackerGlow: "rgba(244, 63, 94, 0.6)",
        laserCyan: "#00f5d4",
        laserRose: "#f43f5e",
        laserAmber: "#fbbf24",
        laserPurple: "#a855f7"
    };

    // Scenario color mapper
    function getScenarioColor(scenario, attack_type) {
        if (attack_type === 'suspicious') return '#f59e0b';
        if (attack_type === 'waf_forbidden') return '#ec4899';
        if (attack_type === 'ban') return '#ef4444';
        if (!scenario) return COLOR_PALETTE.laserRose;
        const s = scenario.toLowerCase();
        if (s.includes('modsecurity') || s.includes('crs') || s.includes('waf') || s.includes('403')) return '#ec4899';
        if (s.includes('ban') || s.includes('block')) return '#ef4444';
        if (s.includes('ssh') || s.includes('bf') || s.includes('bruteforce') || s.includes('probe') || s.includes('mencurigakan')) return '#f59e0b';
        if (s.includes('http') || s.includes('scan') || s.includes('cve')) return '#e879f9';
        return '#38bdf8';
    }

    function hexToRgba(hex, alpha) {
        let c = (hex || '#888888').replace('#', '');
        if (c.length === 3) c = c.split('').map(x => x + x).join('');
        const num = parseInt(c, 16);
        return `rgba(${(num >> 16) & 255}, ${(num >> 8) & 255}, ${num & 255}, ${alpha})`;
    }

    // Bezier math helpers
    function quadPoint(r, u) {
        const t = Math.max(0, Math.min(1, u));
        const mt = 1 - t;
        return {
            x: mt * mt * r.sx + 2 * mt * t * r.cpx + t * t * r.ex,
            y: mt * mt * r.sy + 2 * mt * t * r.cpy + t * t * r.ey
        };
    }

    function rsAng(r, u) {
        const t = Math.max(0, Math.min(1, u));
        const dx = 2 * (1 - t) * (r.cpx - r.sx) + 2 * t * (r.ex - r.cpx);
        const dy = 2 * (1 - t) * (r.cpy - r.sy) + 2 * t * (r.ey - r.cpy);
        return Math.atan2(dy, dx);
    }

    function rsSeg(ctx, r, a, b, steps, col, w, alpha, dash) {
        ctx.beginPath();
        ctx.strokeStyle = col;
        ctx.lineWidth = w;
        ctx.globalAlpha = alpha;
        ctx.lineCap = 'round';
        ctx.lineJoin = 'round';
        if (dash) ctx.setLineDash(dash); else ctx.setLineDash([]);
        const start = Math.max(0, a);
        const end = Math.min(1, b);
        for (let k = 0; k <= steps; k++) {
            const p = quadPoint(r, start + (end - start) * (k / steps));
            if (k === 0) ctx.moveTo(p.x, p.y); else ctx.lineTo(p.x, p.y);
        }
        ctx.stroke();
        ctx.setLineDash([]);
    }

    function rsDot(ctx, x, y, rad, col, alpha) {
        ctx.beginPath();
        ctx.fillStyle = col;
        ctx.globalAlpha = alpha;
        ctx.arc(x, y, Math.max(0.5, rad), 0, Math.PI * 2);
        ctx.fill();
    }

    function rsRing(ctx, x, y, rad, col, w, alpha) {
        ctx.beginPath();
        ctx.strokeStyle = col;
        ctx.lineWidth = w;
        ctx.globalAlpha = alpha;
        ctx.arc(x, y, Math.max(0.5, rad), 0, Math.PI * 2);
        ctx.stroke();
    }

    function rsHead(ctx, p, col, ik, rad) {
        ctx.beginPath();
        ctx.fillStyle = '#ffffff';
        ctx.globalAlpha = 1;
        ctx.arc(p.x, p.y, (rad || 2.5) * ik, 0, Math.PI * 2);
        ctx.fill();
    }

    // 10 Distinct Trajectory Rocket Styles
    const ROCKET_DRAWERS = {
        // 1: Ballistic Rocket
        rakete(ctx, r, t, col, ik) {
            rsSeg(ctx, r, t - 0.16, t, 6, col, 2.5 * ik, 0.85);
            const p = quadPoint(r, t), a = rsAng(r, t);
            ctx.save();
            ctx.translate(p.x, p.y);
            ctx.rotate(a);
            ctx.globalAlpha = 1;
            ctx.beginPath();
            ctx.fillStyle = hexToRgba(col, 0.9);
            ctx.moveTo(-4 * ik, -3.5 * ik);
            ctx.lineTo(-10 * ik, 0);
            ctx.lineTo(-4 * ik, 3.5 * ik);
            ctx.closePath();
            ctx.fill();
            ctx.beginPath();
            ctx.fillStyle = '#ffffff';
            ctx.moveTo(9 * ik, 0);
            ctx.lineTo(-4 * ik, -3.5 * ik);
            ctx.lineTo(-2 * ik, 0);
            ctx.lineTo(-4 * ik, 3.5 * ik);
            ctx.closePath();
            ctx.fill();
            ctx.restore();
        },

        // 2: Honeypot-64 Arc
        hp64(ctx, r, t, col, ik) {
            rsSeg(ctx, r, 0, t, 20, col, 1.8 * ik, 0.45);
            rsSeg(ctx, r, t - 0.12, t, 5, '#ffffff', 2.8 * ik, 0.95);
            const p = quadPoint(r, t);
            rsDot(ctx, p.x, p.y, 4.5 * ik, col, 0.6);
            rsHead(ctx, p, col, ik, 2.4);
        },

        // 3: Laser Pulse
        laserpuls(ctx, r, t, col, ik) {
            rsSeg(ctx, r, 0, 1, 16, col, 0.8 * ik, 0.15);
            rsSeg(ctx, r, t - 0.2, t, 8, col, 3 * ik, 0.95);
            rsHead(ctx, quadPoint(r, t), col, ik, 2.6);
        },

        // 4: Plasma Energy Orb
        plasma(ctx, r, t, col, ik) {
            rsSeg(ctx, r, t - 0.18, t, 6, col, 1.8 * ik, 0.4);
            const p = quadPoint(r, t);
            const rad = (4.5 + Math.sin(performance.now() / 150) * 1.5) * ik;
            rsDot(ctx, p.x, p.y, rad + 4 * ik, col, 0.25);
            rsDot(ctx, p.x, p.y, rad, col, 0.9);
            rsDot(ctx, p.x, p.y, 1.8 * ik, '#ffffff', 1);
        },

        // 5: Electric Blitz (Lightning)
        blitz(ctx, r, t, col, ik) {
            ctx.beginPath();
            ctx.strokeStyle = col;
            ctx.lineWidth = 1.8 * ik;
            ctx.globalAlpha = 0.9;
            ctx.lineJoin = 'round';
            const steps = 12;
            for (let k = 0; k <= steps; k++) {
                const p = quadPoint(r, t * (k / steps));
                const jitter = (Math.sin(k * 7 + performance.now() / 80)) * 4 * ik;
                if (k === 0) ctx.moveTo(p.x, p.y);
                else ctx.lineTo(p.x + jitter, p.y + jitter * 0.5);
            }
            ctx.stroke();
            rsHead(ctx, quadPoint(r, t), col, ik, 2.2);
        },

        // 6: Cosmic Comet
        komet(ctx, r, t, col, ik) {
            rsSeg(ctx, r, t - 0.28, t, 10, col, 2.5 * ik, 0.88);
            const p = quadPoint(r, t);
            rsDot(ctx, p.x, p.y, 7 * ik, col, 0.3);
            rsHead(ctx, p, col, ik, 2.5);
        },

        // 7: Tracer Fire
        tracer(ctx, r, t, col, ik) {
            for (let i = 0; i < 4; i++) {
                const tt = t - i * 0.06;
                if (tt < 0) continue;
                const p = quadPoint(r, tt);
                rsDot(ctx, p.x, p.y, (2.6 - i * 0.45) * ik, col, 1 - i * 0.22);
            }
        },

        // 8: Cyber Data Packet
        paket(ctx, r, t, col, ik) {
            rsSeg(ctx, r, 0, t, 14, col, 1 * ik, 0.35, [3 * ik, 3 * ik]);
            const p = quadPoint(r, t), a = rsAng(r, t);
            ctx.save();
            ctx.translate(p.x, p.y);
            ctx.rotate(a);
            ctx.globalAlpha = 1;
            ctx.fillStyle = col;
            ctx.strokeStyle = '#ffffff';
            ctx.lineWidth = 0.8 * ik;
            ctx.beginPath();
            ctx.rect(-3.5 * ik, -3.5 * ik, 7 * ik, 7 * ik);
            ctx.fill();
            ctx.stroke();
            ctx.restore();
        },

        // 9: Quantum Sinus (Helix)
        sinus(ctx, r, t, col, ik) {
            rsSeg(ctx, r, t - 0.16, t, 5, col, 1.2 * ik, 0.4);
            const p = quadPoint(r, t);
            const a = rsAng(r, t) + Math.PI / 2;
            for (let k = 0; k < 2; k++) {
                const off = Math.sin(performance.now() / 120 + k * Math.PI) * 5 * ik;
                rsDot(ctx, p.x + Math.cos(a) * off, p.y + Math.sin(a) * off, 2 * ik, k ? '#ffffff' : col, 1);
            }
        },

        // 10: Holographic Arc
        hologramm(ctx, r, t, col, ik) {
            rsSeg(ctx, r, 0, 1, 24, col, 0.8 * ik, 0.2);
            rsSeg(ctx, r, 0, t, 16, col, 2.2 * ik, 0.8);
            const p = quadPoint(r, t);
            rsRing(ctx, p.x, p.y, 6 * ik, '#ffffff', 1 * ik, 0.85);
            rsDot(ctx, p.x, p.y, 2 * ik, col, 1);
        }
    };

    // ThreatMap Manager Class
    class CyberThreatMap {
        constructor(options) {
            this.wrapperId = options.wrapperId || 'threatMapWrapper';
            this.svgId = options.svgId || 'threatMapSvg';
            this.canvasId = options.canvasId || 'threatMissilesCanvas';
            this.flightStyle = options.flightStyle || 'rakete';
            
            this.wrapper = document.getElementById(this.wrapperId);
            this.svg = d3.select('#' + this.svgId);
            this.canvas = document.getElementById(this.canvasId);
            this.ctx = this.canvas ? this.canvas.getContext('2d') : null;

            this.width = 1000;
            this.height = 600;
            this.projection = null;
            this.pathGenerator = null;
            this.zoomBehavior = null;

            this.worldData = null;
            this.countriesFeature = [];
            this.threatData = null;
            this.activeMissiles = [];
            this.impactRipples = [];
            this.seenEventIds = new Set();
            this.isInitialLoad = true;

            this.isAnimating = true;
            this.rafId = null;
            this.currentTransform = d3.zoomIdentity;
            this.refreshTimer = null;
            this.missileSeq = 0;

            this.init();
        }

        async init() {
            if (!this.wrapper || !this.svg.node() || !this.canvas) {
                console.warn('[ThreatMap] Container elements not ready.');
                return;
            }

            this.resize();
            window.addEventListener('resize', () => this.resize());

            // 1. Load TopoJSON Data
            try {
                const response = await fetch('/static/data/countries-110m.json');
                this.worldData = await response.json();
                this.countriesFeature = topojson.feature(this.worldData, this.worldData.objects.countries).features;
            } catch (err) {
                console.error('[ThreatMap] Failed to load world TopoJSON:', err);
            }

            // 2. Setup D3 Base Layers
            this.setupBaseMap();

            // 3. Start 60 FPS Canvas Animation Loop
            this.startAnimation();

            // 4. Fetch Live Data
            await this.loadData();

            // 5. Setup periodic polling (every 10s)
            if (this.refreshTimer) clearInterval(this.refreshTimer);
            this.refreshTimer = setInterval(() => this.loadData(false), 10000);
        }

        resize() {
            if (!this.wrapper) return;
            this.width = this.wrapper.clientWidth || 1000;
            this.height = this.wrapper.clientHeight || 600;

            const dpr = window.devicePixelRatio || 1;
            this.canvas.width = this.width * dpr;
            this.canvas.height = this.height * dpr;
            this.canvas.style.width = this.width + 'px';
            this.canvas.style.height = this.height + 'px';

            this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

            // Natural Earth 1 Projection centered on Indonesia/Pacific
            this.projection = d3.geoNaturalEarth1()
                .scale(Math.min(this.width / 4.85, this.height / 2.58))
                .translate([this.width / 2, this.height / 2 + 10]);

            this.pathGenerator = d3.geoPath().projection(this.projection);

            if (this.countriesFeature && this.countriesFeature.length > 0) {
                this.renderMapVectors();
            }
        }

        setupBaseMap() {
            this.svg.selectAll('*').remove();

            // Root container for zoom
            this.gRoot = this.svg.append('g').attr('class', 'map-root');
            this.gOcean = this.gRoot.append('rect').attr('class', 'map-ocean')
                .attr('width', 10000).attr('height', 10000)
                .attr('x', -5000).attr('y', -5000)
                .attr('fill', COLOR_PALETTE.sea);

            this.gGrid = this.gRoot.append('path').attr('class', 'map-graticule');
            this.gCountries = this.gRoot.append('g').attr('class', 'map-countries');
            this.gTarget = this.gRoot.append('g').attr('class', 'map-target');
            this.gOrigins = this.gRoot.append('g').attr('class', 'map-origins');

            // Zoom Behavior
            this.zoomBehavior = d3.zoom()
                .scaleExtent([0.6, 12])
                .on('zoom', (event) => {
                    this.currentTransform = event.transform;
                    this.gRoot.attr('transform', event.transform);
                });

            this.svg.call(this.zoomBehavior);

            this.renderMapVectors();
        }

        renderMapVectors() {
            if (!this.pathGenerator || !this.countriesFeature.length) return;

            // Draw Graticule
            const graticule = d3.geoGraticule()();
            this.gGrid
                .datum(graticule)
                .attr('d', this.pathGenerator)
                .attr('fill', 'none')
                .attr('stroke', COLOR_PALETTE.grid)
                .attr('stroke-width', 0.5);

            // Draw Countries
            const countryPaths = this.gCountries.selectAll('path.country')
                .data(this.countriesFeature, d => d.id);

            countryPaths.enter()
                .append('path')
                .attr('class', 'country')
                .attr('d', this.pathGenerator)
                .attr('fill', COLOR_PALETTE.land)
                .attr('stroke', 'rgba(0, 229, 200, 0.35)')
                .attr('stroke-width', 0.5)
                .attr('stroke-linejoin', 'round')
                .merge(countryPaths)
                .attr('d', this.pathGenerator);

            countryPaths.exit().remove();

            // Draw Central Target SOC: Pontianak, Indonesia
            this.renderTargetBeacon();
        }

        renderTargetBeacon() {
            if (!this.projection) return;
            this.gTarget.selectAll('*').remove();

            const [tx, ty] = this.projection([TARGET_SOC.lon, TARGET_SOC.lat]);
            if (!tx || !ty) return;

            const tGroup = this.gTarget.append('g')
                .attr('transform', `translate(${tx}, ${ty})`)
                .attr('class', 'target-beacon cursor-pointer')
                .on('click', () => {
                    this.showTooltip({
                        title: "🇮🇩 " + TARGET_SOC.name,
                        sub: "Central Core NOC & SOC Defense Gateway",
                        details: `Koordinat: ${TARGET_SOC.lat}°, ${TARGET_SOC.lon}°<br>Zona: Pontianak, Kalimantan Barat, Indonesia`
                    }, tx, ty);
                });

            // Outer Pulse Ring (Animated in SVG)
            tGroup.append('circle')
                .attr('r', 16)
                .attr('fill', 'none')
                .attr('stroke', '#00f0ff')
                .attr('stroke-width', 1.5)
                .attr('opacity', 0.8)
                .append('animate')
                .attr('attributeName', 'r')
                .attr('values', '6;22;28')
                .attr('dur', '2s')
                .attr('repeatCount', 'indefinite');

            tGroup.append('circle')
                .attr('r', 22)
                .attr('fill', 'none')
                .attr('stroke', '#00f0ff')
                .attr('stroke-width', 1)
                .attr('opacity', 0.5)
                .append('animate')
                .attr('attributeName', 'opacity')
                .attr('values', '0.8;0.2;0')
                .attr('dur', '2s')
                .attr('repeatCount', 'indefinite');

            // Solid Core
            tGroup.append('circle')
                .attr('r', 5)
                .attr('fill', '#00f0ff')
                .attr('stroke', '#ffffff')
                .attr('stroke-width', 1.5);

            // Label
            tGroup.append('text')
                .attr('x', 12)
                .attr('y', 4)
                .attr('fill', '#00f0ff')
                .attr('font-size', '10px')
                .attr('font-weight', 'bold')
                .attr('font-family', 'monospace')
                .style('text-shadow', '0 0 6px rgba(0, 240, 255, 0.8)')
                .text('🇮🇩 CENTRAL SOC');
        }

        renderOriginMarkers(missiles) {
            if (!this.projection) return;
            this.gOrigins.selectAll('*').remove();
            if (!missiles || !missiles.length) return;

            // Group active in-flight missiles by origin to prevent overlapping dots
            const originsMap = new Map();
            missiles.forEach(m => {
                const key = `${Math.round(m.sx)},${Math.round(m.sy)}`;
                if (!originsMap.has(key)) {
                    originsMap.set(key, { ...m, count: 1 });
                } else {
                    originsMap.get(key).count++;
                }
            });

            originsMap.forEach((m) => {
                const ox = m.sx;
                const oy = m.sy;

                const oGroup = this.gOrigins.append('g')
                    .attr('transform', `translate(${ox}, ${oy})`)
                    .attr('class', 'origin-marker cursor-pointer')
                    .on('click', () => {
                        window.openThreatIntelModal(m.ip, m.country, m.scenario, m.target_host);
                    })
                    .on('mouseenter', (e) => {
                        this.showTooltip({
                            title: `${m.country || 'Unknown'}`,
                            sub: `IP Terdeteksi: ${m.ip} (SERANGAN AKTIF)`,
                            details: `Skenario: ${m.scenario || 'Exploit'}<br>Target: ${m.target_host || 'Gateway'}`
                        }, ox, oy);
                    })
                    .on('mouseleave', () => this.hideTooltip());

                const col = m.col || '#f43f5e';

                // Pulsing ring while missile is actively flying
                oGroup.append('circle')
                    .attr('r', 8)
                    .attr('fill', 'none')
                    .attr('stroke', col)
                    .attr('stroke-width', 1.5)
                    .append('animate')
                    .attr('attributeName', 'r')
                    .attr('values', '4;14')
                    .attr('dur', '1.2s')
                    .attr('repeatCount', 'indefinite');

                // Origin Dot
                oGroup.append('circle')
                    .attr('r', 4.5)
                    .attr('fill', col)
                    .attr('stroke', '#ffffff')
                    .attr('stroke-width', 1)
                    .attr('opacity', 0.95);
            });
        }

        showTooltip(data, sx, sy) {
            const tip = document.getElementById('threatMapTooltip');
            const content = document.getElementById('threatTooltipContent');
            if (!tip || !content) return;

            content.innerHTML = `
                <div class="font-bold text-cyan-300 text-xs mb-1 flex items-center justify-between">
                    <span>${data.title}</span>
                </div>
                <div class="text-[11px] text-amber-300 font-mono mb-1.5">${data.sub}</div>
                <div class="text-[10px] text-slate-300 leading-relaxed">${data.details}</div>
            `;

            // Position tooltip relative to transform
            const k = this.currentTransform.k;
            const tx = this.currentTransform.x;
            const ty = this.currentTransform.y;
            const screenX = sx * k + tx;
            const screenY = sy * k + ty;

            tip.style.left = Math.min(this.width - 240, Math.max(10, screenX + 15)) + 'px';
            tip.style.top = Math.min(this.height - 120, Math.max(10, screenY - 20)) + 'px';
            tip.classList.remove('hidden');
        }

        hideTooltip() {
            const tip = document.getElementById('threatMapTooltip');
            if (tip) tip.classList.add('hidden');
        }

        async loadData(showLoading = true) {
            const refreshIcon = document.getElementById('iconThreatRefresh');
            if (refreshIcon) refreshIcon.classList.add('fa-spin');

            try {
                const res = await fetch('/api/v1/dashboard/attack-map');
                if (!res.ok) throw new Error('HTTP ' + res.status);
                const data = await res.json();
                this.threatData = data;

                // 1. Update KPI Counters
                this.updateKPIs(data);

                // 2. Process attack vectors (only spawn if brand-new attack event arrives)
                if (data.attack_vectors && data.attack_vectors.length > 0) {
                    this.spawnMissilesFromVectors(data.attack_vectors);
                }

                // 3. Render Top Countries Panel
                this.renderTopCountries(data.countries || []);

                // 4. Render Live Stream Ticker
                this.renderLiveTicker(data.attack_vectors || []);

            } catch (err) {
                console.error('[ThreatMap] Error loading attack map data:', err);
            } finally {
                if (refreshIcon) {
                    setTimeout(() => refreshIcon.classList.remove('fa-spin'), 600);
                }
            }
        }

        updateKPIs(data) {
            const elTotal = document.getElementById('kpiThreatTotal');
            const elCountries = document.getElementById('kpiThreatCountries');
            const elBans = document.getElementById('kpiThreatBans');
            const elWaf = document.getElementById('kpiThreatWaf');

            if (elTotal) elTotal.textContent = (data.total_attacks_intercepted || 0).toLocaleString();
            if (elCountries) elCountries.textContent = (data.countries ? data.countries.length : 0);
            if (elBans) elBans.textContent = (data.total_active_bans || 0).toLocaleString();
            if (elWaf) elWaf.textContent = (data.total_waf_forbidden || 0).toLocaleString();
        }

        renderTopCountries(countries) {
            const container = document.getElementById('threatCountryList');
            if (!container) return;

            if (!countries || countries.length === 0) {
                container.innerHTML = '<div class="text-center py-6 text-slate-500 text-xs">Tidak ada data penyerang.</div>';
                return;
            }

            const maxAttacks = Math.max(...countries.map(c => c.total_attacks || 1), 1);

            let html = '';
            countries.slice(0, 10).forEach((c, idx) => {
                const pct = c.percentage || Math.round((c.total_attacks / maxAttacks) * 100);
                const firstIp = (c.sample_ips && c.sample_ips.length > 0) ? c.sample_ips[0] : '';

                html += `
                <div class="p-2.5 rounded-xl bg-slate-900/60 border border-slate-800/80 hover:border-cyan-500/50 transition duration-150 flex flex-col space-y-1.5 cursor-pointer" onclick="window.openThreatIntelModal('${firstIp}', '${c.country}', '${c.primary_scenario}', 'Gateway')">
                    <div class="flex items-center justify-between text-xs font-medium">
                        <div class="flex items-center space-x-2 truncate">
                            <span class="text-base">${c.flag || '🌐'}</span>
                            <span class="text-white font-semibold truncate max-w-[130px]">${c.country}</span>
                        </div>
                        <div class="flex items-center space-x-2 font-mono text-[11px]">
                            <span class="text-cyan-400 font-bold">${c.total_attacks.toLocaleString()}</span>
                            <span class="text-slate-500 text-[10px]">(${pct}%)</span>
                        </div>
                    </div>
                    <!-- Progress bar -->
                    <div class="w-full bg-slate-800/80 h-1.5 rounded-full overflow-hidden">
                        <div class="bg-gradient-to-r from-cyan-500 to-rose-500 h-full rounded-full" style="width: ${Math.min(100, Math.max(8, pct))}%"></div>
                    </div>
                    <div class="flex items-center justify-between text-[10px] text-slate-400 font-mono pt-0.5">
                        <span class="truncate max-w-[170px] text-slate-500">${c.primary_scenario || 'Vektor Umum'}</span>
                        <span class="text-rose-400 font-semibold">${c.ban_count || 0} Ban · ${c.waf_count || 0} WAF</span>
                    </div>
                </div>`;
            });

            container.innerHTML = html;
        }

        renderLiveTicker(vectors) {
            const ticker = document.getElementById('threatLiveTicker');
            if (!ticker) return;

            if (!vectors || vectors.length === 0) {
                ticker.innerHTML = '<div class="text-center py-8 text-slate-500 text-xs">Belum ada aktivitas baru.</div>';
                return;
            }

            let html = '';
            vectors.slice(0, 15).forEach(v => {
                const col = getScenarioColor(v.scenario);
                const isBan = (v.attack_type === 'ban' || (v.badge && v.badge.includes('BAN')));

                html += `
                <div class="p-2.5 rounded-xl bg-slate-900/70 border border-slate-800/80 hover:border-cyan-500/60 transition duration-150 flex items-start justify-between gap-2 text-xs">
                    <div class="flex items-start space-x-2 min-w-0">
                        <span class="text-base mt-0.5">${v.flag || '🌐'}</span>
                        <div class="min-w-0">
                            <div class="flex items-center gap-2">
                                <button onclick="window.openThreatIntelModal('${v.source_ip}', '${v.country}', '${v.scenario}', '${v.target_host}')" class="font-mono font-bold text-cyan-300 hover:text-cyan-200 hover:underline transition truncate text-left">
                                    ${v.source_ip}
                                </button>
                                <span class="px-1.5 py-0.2 rounded text-[9px] font-mono ${isBan ? 'bg-rose-950 text-rose-300 border border-rose-800' : 'bg-emerald-950 text-emerald-300 border border-emerald-800'}">
                                    ${isBan ? '⛔ TELAH DI-BAN' : '🛡️ DITOLAK WAF 403'}
                                </span>
                            </div>
                            <div class="text-[10px] text-slate-400 truncate mt-0.5">
                                → Target: <span class="text-emerald-400 font-medium">${v.target_host}</span> (${v.target_ip || '172.1.0.0'})
                            </div>
                            <div class="text-[9px] text-slate-500 font-mono truncate flex items-center justify-between">
                                <span>${v.scenario || 'web-attack'}</span>
                                <span class="text-slate-600">${v.timestamp || ''}</span>
                            </div>
                        </div>
                    </div>
                    <button onclick="window.openThreatIntelModal('${v.source_ip}', '${v.country}', '${v.scenario}', '${v.target_host}')" class="px-2 py-1 rounded-lg bg-slate-800 hover:bg-cyan-950 hover:text-cyan-300 border border-slate-700 text-slate-300 text-[10px] font-mono transition shrink-0" title="Threat Intel Deep Dive">
                        <i class="fa-solid fa-crosshairs mr-1"></i>Intel
                    </button>
                </div>`;
            });

            ticker.innerHTML = html;
        }

        spawnMissilesFromVectors(vectors) {
            if (!this.projection || !vectors || !vectors.length) return;

            // Memory guard for seen events set
            if (this.seenEventIds.size > 2000) {
                const arr = Array.from(this.seenEventIds);
                this.seenEventIds = new Set(arr.slice(arr.length - 1000));
            }

            if (this.isInitialLoad) {
                // On initial load: register ALL vectors
                vectors.forEach(v => {
                    const key = v.event_id || `${v.source_ip}_${v.target_host}`;
                    this.seenEventIds.add(key);
                });

                // Launch active initial batch so SOC operator can immediately see the threat map:
                // Prioritize suspicious events (which will loop 5-6 times then disappear) and recent mitigations
                const initialBatch = vectors.slice(0, 4);
                this.launchMissileBatch(initialBatch);
                this.isInitialLoad = false;
                return;
            }

            // On subsequent periodic polls (every 10s):
            // Check for genuine NEW events that arrived since last poll
            const newEvents = [];
            for (const v of vectors) {
                const key = v.event_id || `${v.source_ip}_${v.target_host}`;
                if (!this.seenEventIds.has(key)) {
                    this.seenEventIds.add(key);
                    newEvents.push(v);
                }
            }

            if (newEvents.length > 0) {
                console.log(`[ThreatMap] Menemukan ${newEvents.length} event serangan baru. Meluncurkan animasi...`);
                this.launchMissileBatch(newEvents.slice(0, 5));
            }
        }

        launchMissileBatch(vectors) {
            if (!this.projection || !vectors || !vectors.length) return;

            const [ex, ey] = this.projection([TARGET_SOC.lon, TARGET_SOC.lat]);
            if (!ex || !ey) return;

            vectors.forEach((v, idx) => {
                const pt = this.projection([v.lon, v.lat]);
                if (!pt) return;
                const [sx, sy] = pt;

                const dx = ex - sx;
                const dy = ey - sy;
                const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
                const nx = -dy / dist;
                const ny = dx / dist;

                // Alternate arc lane offsets so missiles don't completely overlap
                const lane = (((++this.missileSeq) % 7) - 3) * 14;
                const arcLift = Math.min(dist * 0.35, 140);

                const durationMs = 2600 + Math.random() * 800;
                const staggerDelay = idx * 240;

                const attackType = v.attack_type || (v.badge && v.badge.includes('BAN') ? 'ban' : 'suspicious');
                const maxLoops = v.max_loops || (attackType === 'suspicious' ? 6 : 2);

                this.activeMissiles.push({
                    id: this.missileSeq,
                    ip: v.source_ip,
                    country: v.country,
                    target_host: v.target_host,
                    scenario: v.scenario,
                    badge: v.badge || (attackType === 'ban' ? '⛔ TELAH DI-BAN' : (attackType === 'waf_forbidden' ? '🛡️ DITOLAK WAF 403' : '⚠️ ANCAMAN MENCURIGAKAN')),
                    attack_type: attackType,
                    col: getScenarioColor(v.scenario, attackType),
                    currentLoop: 0,
                    maxLoops: maxLoops,
                    sx, sy,
                    ex, ey,
                    cpx: (sx + ex) / 2 + nx * lane,
                    cpy: (sy + ey) / 2 - arcLift + ny * lane,
                    startTime: performance.now() + staggerDelay,
                    duration: durationMs,
                    t: 0
                });
            });

            this.renderOriginMarkers(this.activeMissiles);
            this.updateStatusBadge();
        }

        startAnimation() {
            const self = this;
            let lastFpsCalc = performance.now();
            let frameCount = 0;
            const fpsEl = document.getElementById('threatMapFpsLabel');

            function loop(now) {
                if (self.isAnimating) {
                    self.renderCanvasFrame(now);
                    frameCount++;
                    if (now - lastFpsCalc >= 1000) {
                        const fps = Math.round((frameCount * 1000) / (now - lastFpsCalc));
                        if (fpsEl) fpsEl.textContent = `Engine: ${fps} FPS Canvas`;
                        frameCount = 0;
                        lastFpsCalc = now;
                    }
                }
                self.rafId = requestAnimationFrame(loop);
            }

            this.rafId = requestAnimationFrame(loop);
        }

        renderCanvasFrame(now) {
            if (!this.ctx) return;

            // Clear Canvas
            this.ctx.save();
            this.ctx.setTransform(1, 0, 0, 1, 0, 0);
            this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
            this.ctx.restore();

            // Apply D3 Zoom & Pan Transform to Canvas
            const k = this.currentTransform.k;
            const tx = this.currentTransform.x;
            const ty = this.currentTransform.y;
            const ik = 1 / Math.max(0.1, k);

            this.ctx.save();
            this.ctx.translate(tx, ty);
            this.ctx.scale(k, k);

            // 1. Draw Active Missiles
            const drawer = ROCKET_DRAWERS[this.flightStyle] || ROCKET_DRAWERS.rakete;
            const survivingMissiles = [];

            for (let i = 0; i < this.activeMissiles.length; i++) {
                const m = this.activeMissiles[i];
                if (now < m.startTime) {
                    survivingMissiles.push(m);
                    continue;
                }

                const elapsed = now - m.startTime;
                m.t = elapsed / m.duration;

                if (m.t >= 1) {
                    // Rudal mencapai sasaran Pontianak SOC!
                    m.currentLoop = (m.currentLoop || 0) + 1;
                    const maxLoops = m.maxLoops || (m.attack_type === 'suspicious' ? 6 : 2);

                    // Durasi penampakan perisai & label mitigasi:
                    // Untuk banned & denied: 4200ms (4.2 detik) agar tidak terlalu cepat hilang!
                    // Untuk suspicious: 2400ms per lintasan
                    const rippleDuration = (m.attack_type === 'suspicious') ? 2400 : 4200;

                    this.impactRipples.push({
                        x: m.ex,
                        y: m.ey,
                        col: m.col,
                        born: now,
                        maxR: (m.attack_type === 'suspicious') ? 24 * ik : 34 * ik,
                        duration: rippleDuration,
                        badge: m.badge || (m.attack_type === 'ban' ? '⛔ TELAH DI-BAN' : '🛡️ DITOLAK WAF 403'),
                        ip: m.ip,
                        target_host: m.target_host,
                        loopInfo: (m.attack_type === 'suspicious') ? `(Lintasan ${m.currentLoop}/${maxLoops})` : '',
                        attack_type: m.attack_type
                    });

                    // Cek apakah masih dalam batas perulangan:
                    if (m.currentLoop < maxLoops) {
                        // Loop kembali: jeda sejenak lalu luncurkan lagi
                        m.startTime = now + 400 + Math.random() * 400;
                        m.t = 0;
                        survivingMissiles.push(m);
                    } else {
                        // SUDAH SELESAI 5-6 KALI (atau sanksi mitigasi selesai)!
                        // Habis itu HILANG KEMBALI jika belum ada tindakan!
                    }
                } else {
                    drawer(this.ctx, m, m.t, m.col, ik);
                    survivingMissiles.push(m);
                }
            }
            if (this.activeMissiles.length !== survivingMissiles.length) {
                this.activeMissiles = survivingMissiles;
                this.renderOriginMarkers(this.activeMissiles);
                this.updateStatusBadge();
            } else {
                this.activeMissiles = survivingMissiles;
            }

            // 2. Draw Impact Ripples & Prominent Cyber Defense HUD Card on Pontianak
            const survivingRipples = [];
            for (let i = 0; i < this.impactRipples.length; i++) {
                const rip = this.impactRipples[i];
                const age = now - rip.born;
                if (age < rip.duration) {
                    const progress = age / rip.duration;
                    const r = rip.maxR * (0.2 + progress * 0.8);
                    
                    // Stay visible for first 65% of duration, then smooth fade-out
                    const alpha = progress < 0.65 ? 0.95 : (1 - progress) / 0.35 * 0.95;

                    // Double concentric defense shockwave rings
                    rsRing(this.ctx, rip.x, rip.y, r, rip.col, 2 * ik, alpha * 0.85);
                    rsRing(this.ctx, rip.x, rip.y, r * 0.5, rip.col, 1.2 * ik, alpha * 0.5);

                    // Prominent Cyber Defense HUD Card Pill
                    if (rip.badge && alpha > 0.08) {
                        this.ctx.save();
                        
                        const titleText = `${rip.badge} ${rip.loopInfo || ''}`;
                        const subText = `${rip.ip || ''} → ${rip.target_host || 'Gateway'}`;
                        
                        this.ctx.font = `bold ${Math.max(10, 11 * ik)}px monospace`;
                        const textW = Math.max(this.ctx.measureText(titleText).width, this.ctx.measureText(subText).width) + 24 * ik;
                        const boxH = 34 * ik;
                        const boxX = rip.x - textW / 2;
                        const boxY = rip.y - r - boxH - 6 * ik;

                        // Background Card with Border Glow
                        this.ctx.fillStyle = hexToRgba('#040915', Math.min(0.94, alpha));
                        this.ctx.strokeStyle = hexToRgba(rip.col, alpha);
                        this.ctx.lineWidth = 1.4 * ik;
                        
                        this.ctx.beginPath();
                        if (this.ctx.roundRect) {
                            this.ctx.roundRect(boxX, boxY, textW, boxH, 6 * ik);
                        } else {
                            this.ctx.rect(boxX, boxY, textW, boxH);
                        }
                        this.ctx.fill();
                        this.ctx.stroke();

                        // Title Line
                        this.ctx.textAlign = 'center';
                        this.ctx.fillStyle = hexToRgba(rip.col, alpha);
                        this.ctx.fillText(titleText, rip.x, boxY + 14 * ik);

                        // Subtitle Line (Target Host + IP)
                        this.ctx.font = `${Math.max(9, 9.5 * ik)}px monospace`;
                        this.ctx.fillStyle = hexToRgba('#cbd5e1', alpha * 0.95);
                        this.ctx.fillText(subText, rip.x, boxY + 27 * ik);

                        this.ctx.restore();
                    }

                    survivingRipples.push(rip);
                }
            }
            this.impactRipples = survivingRipples;

            this.ctx.restore();

            // Update status badge (Standby vs Intercepting)
            this.updateStatusBadge();
        }

        updateStatusBadge() {
            const badgeEl = document.getElementById('threatMapStatusBadge');
            const dotEl = document.getElementById('threatMapStatusDot');
            const textEl = document.getElementById('threatMapStatusText');
            if (!badgeEl || !textEl) return;

            const activeCount = this.activeMissiles.length;
            if (activeCount > 0) {
                badgeEl.className = 'px-2.5 py-1 rounded-lg bg-rose-950/90 border border-rose-700/80 text-[10px] font-mono text-rose-300 backdrop-blur-md flex items-center gap-1.5 shadow-lg transition duration-200';
                if (dotEl) dotEl.className = 'w-2 h-2 rounded-full bg-rose-400 animate-ping';
                textEl.textContent = `INTERCEPTING · ${activeCount} SERANGAN AKTIF`;
            } else {
                badgeEl.className = 'px-2.5 py-1 rounded-lg bg-emerald-950/90 border border-emerald-700/80 text-[10px] font-mono text-emerald-300 backdrop-blur-md flex items-center gap-1.5 shadow-lg transition duration-200';
                if (dotEl) dotEl.className = 'w-2 h-2 rounded-full bg-emerald-400';
                textEl.textContent = 'STANDBY · MENUNGGU SERANGAN BARU';
            }
        }

        replayRecent() {
            if (!this.threatData || !this.threatData.attack_vectors) return;
            const sample = this.threatData.attack_vectors.slice(0, 4);
            sample.forEach(v => {
                const key = v.event_id || `${v.source_ip}_${v.attack_type}_${v.timestamp || v.scenario}`;
                this.seenEventIds.delete(key);
            });
            this.launchMissileBatch(sample);
        }

        zoomBy(factor) {
            if (!this.svg || !this.zoomBehavior) return;
            this.svg.transition().duration(300).call(this.zoomBehavior.scaleBy, factor);
        }

        resetHome() {
            if (!this.svg || !this.zoomBehavior || !this.projection) return;
            const [hx, hy] = this.projection([TARGET_SOC.lon, TARGET_SOC.lat]);
            const scale = 2.0;
            const tx = this.width / 2 - hx * scale;
            const ty = this.height / 2 - hy * scale;

            const homeTransform = d3.zoomIdentity.translate(tx, ty).scale(scale);
            this.svg.transition().duration(600).call(this.zoomBehavior.transform, homeTransform);
        }

        toggleAnimation() {
            this.isAnimating = !this.isAnimating;
            const icon = document.getElementById('iconThreatAnim');
            const text = document.getElementById('textThreatAnim');
            if (icon) {
                icon.className = this.isAnimating ? 'fa-solid fa-pause text-cyan-400' : 'fa-solid fa-play text-amber-400';
            }
            if (text) {
                text.textContent = this.isAnimating ? '60 FPS' : 'PAUSED';
            }
        }

        setFlightStyle(style) {
            if (ROCKET_DRAWERS[style]) {
                this.flightStyle = style;
            }
        }
    }

    // Expose Global Instance
    let threatMapInstance = null;

    function initThreatMap() {
        if (!threatMapInstance) {
            threatMapInstance = new CyberThreatMap({
                wrapperId: 'threatMapWrapper',
                svgId: 'threatMapSvg',
                canvasId: 'threatMissilesCanvas'
            });
        }
        return threatMapInstance;
    }

    window.initThreatMap = initThreatMap;
    window.getThreatMapInstance = () => threatMapInstance;

    // Helper bindings for UI buttons
    window.changeThreatFlightStyle = function (style) {
        if (threatMapInstance) threatMapInstance.setFlightStyle(style);
    };

    window.zoomThreatMap = function (factor) {
        if (threatMapInstance) threatMapInstance.zoomBy(factor);
    };

    window.resetThreatMapZoom = function () {
        if (threatMapInstance) threatMapInstance.resetHome();
    };

    window.toggleThreatAnimation = function () {
        if (threatMapInstance) threatMapInstance.toggleAnimation();
    };

    window.loadThreatMapData = function (showLoading) {
        if (threatMapInstance) threatMapInstance.loadData(showLoading);
    };

    window.replayRecentThreats = function () {
        if (threatMapInstance) threatMapInstance.replayRecent();
    };

})(window);

