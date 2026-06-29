const express = require('express');
const ping = require('ping');
const path = require('path');
const dns = require('dns').promises;
const net = require('net');
const { exec } = require('child_process');

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

let hostsActivos = [];
let estaEscaneando = false;
let ultimaRedEscaneada = ""; 
let intervaloCiclico = null;

const IP_INICIO = 1;
const IP_FIN = 254;

// Fabricantes de equipos de red e infraestructura Wi-Fi física (Routers/APs)
const ROUTER_VENDORS = {
    '00:30:f1': 'Huawei Enterprise', '00:e0:fc': 'Huawei Infrastructure',
    '50:c7:bf': 'TP-Link Router/AP', '98:de:d0': 'TP-Link Infrastructure', 'b0:4e:26': 'TP-Link',
    '00:14:bf': 'Linksys Cisco', '00:23:69': 'Cisco Linksys', '00:1a:c3': 'Asus Tek', 
    'b0:6e:bf': 'Asus Router', '00:0c:42': 'MikroTik', '4c:5e:0c': 'Routerboard',
    '74:83:c2': 'Ubiquiti Networks (UBNT)', 'fc:ec:da': 'Ubiquiti UniFi', '18:e8:29': 'Ubiquiti',
    '00:18:0a': 'Cisco Systems', '00:2a:6a': 'Cisco',
    '00:1f:a4': 'D-Link', '1c:7e:e5': 'D-Link Systems',
    '84:16:f9': 'Netgear', '00:1e:2a': 'Netgear'
};

app.get('/api/status', (req, res) => {
    res.json({
        hosts: hostsActivos,
        estaEscaneando: estaEscaneando,
        ultimaRed: ultimaRedEscaneada
    });
});

function verificarPuerto(ip, puerto, timeout = 300) {
    return new Promise((resolve) => {
        const socket = new net.Socket();
        socket.setTimeout(timeout);
        
        socket.on('connect', () => {
            socket.destroy();
            resolve(true);
        });
        
        socket.on('timeout', () => {
            socket.destroy();
            resolve(false);
        });
        
        socket.on('error', () => {
            socket.destroy();
            resolve(false);
        });
        
        socket.connect(puerto, ip);
    });
}

function getMacAddress(ip) {
    return new Promise((resolve) => {
        const cmd = process.platform === 'win32' ? `arp -a ${ip}` : `arp -n ${ip}`;
        exec(cmd, (err, stdout) => {
            if (err) return resolve(null);
            
            const macRegex = /([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})/;
            const match = stdout.match(macRegex);
            if (match) {
                resolve(match[0].replace(/-/g, ':').toLowerCase());
            } else {
                resolve(null);
            }
        });
    });
}

// Analizador profundo de comportamiento de infraestructura física
async function identificarDispositivo(ip, mac) {
    // 1. Validar si es Impresora de Red (Puertos estándar de impresión RAW/LPD)
    const esImpresora = await verificarPuerto(ip, 9100) || await verificarPuerto(ip, 515);
    if (esImpresora) return { name: "Impresora de Red", tipo: "impresora" };

    // 2. Validar si es Biométrico
    const esBiometrico = await verificarPuerto(ip, 4370);
    if (esBiometrico) return { name: "Reloj Biométrico", tipo: "biometrico" };

    // 3. DETECCIÓN DE ROUTERS / APs FÍSICOS (Estrategia combinada de puertos de gestión + MAC)
    // Los routers físicos exponen paneles HTTP/HTTPS/UPnP para que el administrador entre a configurarlos.
    const tienePanelGestion = await verificarPuerto(ip, 80) || await verificarPuerto(ip, 443) || await verificarPuerto(ip, 8080);
    const tieneUpnpDescubrimiento = await verificarPuerto(ip, 1900); // Muy común en routers hogareños/oficinas

    if (mac) {
        const prefijo = mac.substring(0, 8).toLowerCase();
        const vendorConocido = ROUTER_VENDORS[prefijo];

        // Si la MAC pertenece a marcas de red puras (Ubiquiti, MikroTik) o tiene puertos de gestión web
        if (vendorConocido && (tienePanelGestion || tieneUpnpDescubrimiento)) {
            return { name: `Router/AP Físico (${vendorConocido})`, tipo: "wifi" };
        } else if (vendorConocido) {
            // Caso alternativo: es de marca de red, pero tiene los puertos cerrados
            return { name: `Dispositivo de Infraestructura (${vendorConocido})`, tipo: "wifi" };
        }
    }

    // Si no coincide la MAC, pero tiene puertos de gestión web típicos de un Router/AP neutro
    if (tienePanelGestion && tieneUpnpDescubrimiento) {
        return { name: "Router / Punto de Acceso Wi-Fi", tipo: "wifi" };
    }

    return null;
}

function getHostnameViaPingA(ip) {
    return new Promise((resolve) => {
        exec(`ping -a -n 1 -w 400 ${ip}`, (error, stdout) => {
            if (error) return resolve(null);
            const match = stdout.match(/ping a\s+([^\s\[]+)\s+\[/i);
            if (match && match[1] && !match[1].includes(ip)) {
                resolve(match[1]);
            } else {
                resolve(null);
            }
        });
    });
}

async function getHostnameByDns(ip) {
    try {
        const names = await dns.reverse(ip);
        return names.length > 0 ? names[0] : null;
    } catch {
        return null;
    }
}

app.post('/api/scan', async (req, res) => {
    const { redBase } = req.body;

    if (!redBase || !redBase.endsWith('.') || redBase.split('.').length !== 4) {
        return res.status(400).json({ error: "Formato inválido. Debe terminar en punto, ej: 10.1.1." });
    }

    if (estaEscaneando) {
        return res.status(429).json({ error: "Ya hay un escaneo en curso." });
    }

    if (intervaloCiclico) {
        clearInterval(intervaloCiclico);
        intervaloCiclico = null;
    }

    hostsActivos = [];
    ultimaRedEscaneada = redBase;
    
    escanearRedMasivo(redBase);

    res.json({ mensaje: "Escaneo iniciado." });
});

async function escanearRedMasivo(redBase) {
    estaEscaneando = true;
    console.log(`[MONITOREO] Buscando infraestructura física en: ${redBase}${IP_INICIO} al ${IP_FIN}...`);
    
    let promesasDePing = [];

    for (let i = IP_INICIO; i <= IP_FIN; i++) {
        const ip = `${redBase}${i}`;
        
        let promesa = ping.promise.probe(ip, { timeout: 1.2 })
            .then(async (res) => {
                if (res.alive) {
                    const mac = await getMacAddress(ip);
                    const hardware = await identificarDispositivo(ip, mac);
                    
                    let nombreFinal = "";
                    let tipoFinal = "host"; 
                    
                    if (hardware) {
                        nombreFinal = hardware.name;
                        tipoFinal = hardware.tipo;
                    } else {
                        let nombreReal = await getHostnameViaPingA(ip) || await getHostnameByDns(ip);
                        nombreFinal = nombreReal ? nombreReal : `Equipo Cableado .${ip.split('.').pop()}`;
                        
                        // Si el nombre de red expone palabras de infraestructura
                        if (nombreReal) {
                            const nameLower = nombreReal.toLowerCase();
                            if (nameLower.includes('router') || nameLower.includes('ap-') || nameLower.includes('unifi') || nameLower.includes('tplink')) {
                                tipoFinal = "wifi";
                                nombreFinal = `Router detectado por nombre (${nombreReal})`;
                            }
                        }
                    }
                    
                    hostsActivos.push({
                        name: nombreFinal, 
                        ip: ip,
                        mac: mac || "Desconocida",
                        status: "online",
                        tipo: tipoFinal,
                        consecutiveFails: 0
                    });
                }
            })
            .catch(() => {});
        
        promesasDePing.push(promesa);
    }

    await Promise.all(promesasDePing);
    
    hostsActivos.sort((a, b) => parseInt(a.ip.split('.').pop()) - parseInt(b.ip.split('.').pop()));
    estaEscaneando = false;

    activarMonitoreoCiclico();
}

function activarMonitoreoCiclico() {
    intervaloCiclico = setInterval(async () => {
        if (estaEscaneando || hostsActivos.length === 0) return;
        
        for (let host of hostsActivos) {
            try {
                const res = await ping.promise.probe(host.ip, { timeout: 1.2 });
                if (res.alive) {
                    host.status = "online";
                    host.consecutiveFails = 0;
                } else {
                    host.consecutiveFails++;
                    host.status = host.consecutiveFails >= 10 ? "warning" : "offline";
                }
            } catch {
                host.consecutiveFails++;
                host.status = host.consecutiveFails >= 10 ? "warning" : "offline";
            }
        }
    }, 5000);
}

app.listen(PORT, () => {
    console.log(`Servidor corriendo en http://localhost:${PORT}`);
});


