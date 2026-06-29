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
        // Ejecución nativa para las tablas ARP en Debian 13 mediante ip neighbor
        const cmd = process.platform === 'win32' ? `arp -a ${ip}` : `ip neighbor show ${ip}`;
        exec(cmd, (err, stdout) => {
            if (err || !stdout) return resolve(null);
            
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

function getHostnameLinux(ip) {
    return new Promise((resolve) => {
        exec(`getent hosts ${ip}`, (error, stdout) => {
            if (error || !stdout) return resolve(null);
            const parts = stdout.trim().split(/\s+/);
            if (parts.length > 1) {
                resolve(parts[1]);
            } else {
                resolve(null);
            }
        });
    });
}

function getHostnameViaPingA(ip) {
    return new Promise((resolve) => {
        if (process.platform !== 'win32') {
            return resolve(null);
        }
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

// Clasificación estricta: impresora, biométrico o host común
async function identificarDispositivo(ip) {
    const esImpresora = await verificarPuerto(ip, 9100) || await verificarPuerto(ip, 515);
    if (esImpresora) return { name: "Impresora de Red", tipo: "impresora" };

    const esBiometrico = await verificarPuerto(ip, 4370);
    if (esBiometrico) return { name: "Reloj Biométrico", tipo: "biometrico" };

    return null;
}

app.post('/api/scan', async (req, res) => {
    const { redBase } = req.body;

    if (!redBase || !redBase.endsWith('.') || redBase.split('.').length !== 4) {
        return res.status(400).json({ error: "Formato inválido. Debe terminar en punto, ej: 10.1.2." });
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
    console.log(`[MONITOREO] Escaneando red en Debian: ${redBase}${IP_INICIO} al ${IP_FIN}...`);
    
    let promesasDePing = [];

    for (let i = IP_INICIO; i <= IP_FIN; i++) {
        const ip = `${redBase}${i}`;
        
        const pingConfig = process.platform === 'win32' 
            ? { timeout: 1.2 } 
            : { timeout: 1, extra: ['-c', '1', '-W', '1'] };

        let promesa = ping.promise.probe(ip, pingConfig)
            .then(async (res) => {
                if (res.alive) {
                    const mac = await getMacAddress(ip);
                    const hardware = await identificarDispositivo(ip);
                    
                    let nombreFinal = "";
                    let tipoFinal = "host"; 
                    
                    if (hardware) {
                        nombreFinal = hardware.name;
                        tipoFinal = hardware.tipo;
                    } else {
                        let nombreReal = await getHostnameViaPingA(ip) || await getHostnameLinux(ip) || await getHostnameByDns(ip);
                        nombreFinal = nombreReal ? nombreReal : `Equipo Cableado .${ip.split('.').pop()}`;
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
                const pingConfig = process.platform === 'win32' 
                    ? { timeout: 1.2 } 
                    : { timeout: 1, extra: ['-c', '1', '-W', '1'] };

                const res = await ping.promise.probe(host.ip, pingConfig);
                if (res.alive) {
                    host.status = "online";
                    host.consecutiveFails = 0;
                } else {
                    host.status = "offline";
                }
            } catch {
                host.status = "offline";
            }
        }
    }, 5000);
}

app.listen(PORT, () => {
    console.log(`Servidor de monitoreo corriendo en el puerto ${PORT}`);
});