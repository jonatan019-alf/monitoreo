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

function verificarPuerto(ip, puerto, timeout = 400) {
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

// Retorna el nombre legible y el tipo de categoría exacto
async function identificarDispositivo(ip) {
    const esImpresora = await verificarPuerto(ip, 9100) || await verificarPuerto(ip, 515);
    if (esImpresora) {
        return { name: "Impresora de Red", tipo: "impresora" };
    }

    const esBiometrico = await verificarPuerto(ip, 4370);
    if (esBiometrico) {
        return { name: "Reloj Biométrico", tipo: "biometrico" };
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
    console.log(`[MONITOREO] Barriendo red: ${redBase}${IP_INICIO} al ${IP_FIN}...`);
    
    let promesasDePing = [];

    for (let i = IP_INICIO; i <= IP_FIN; i++) {
        const ip = `${redBase}${i}`;
        
        let promesa = ping.promise.probe(ip, { timeout: 1.2 })
            .then(async (res) => {
                if (res.alive) {
                    const hardware = await identificarDispositivo(ip);
                    
                    let nombreFinal = "";
                    let tipoFinal = "host"; // Categoría por defecto
                    
                    if (hardware) {
                        nombreFinal = hardware.name;
                        tipoFinal = hardware.tipo;
                    } else {
                        let nombreReal = await getHostnameViaPingA(ip) || await getHostnameByDns(ip);
                        nombreFinal = nombreReal ? nombreReal : `Dispositivo .${ip.split('.').pop()}`;
                    }
                    
                    hostsActivos.push({
                        name: nombreFinal, 
                        ip: ip,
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
    console.log(`Servidor con división de categorías corriendo en http://localhost:${PORT}`);
});