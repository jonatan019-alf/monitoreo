const express = require('express');
const ping = require('ping');
const path = require('path');
const dns = require('dns').promises;
const { exec } = require('child_process');

const app = express();
const PORT = 3000;

// Configuración del rango de red a escanear (Ajustalo a tu subred)
const RED_BASE = "10.1.2."; 
const IP_INICIO = 1;
const IP_FIN = 254;

let hostsActivos = [];
let estaEscaneando = false;

app.use(express.static(path.join(__dirname, 'public')));

// API para el Frontend
app.get('/api/status', (req, res) => {
    res.json(hostsActivos);
});

// Método 1: Intenta obtener el nombre usando el comando nativo de Windows (ping -a)
function getHostnameViaPingA(ip) {
    return new Promise((resolve) => {
        // Ejecuta un solo ping para resolver el nombre netBIOS/DNS local
        exec(`ping -a -n 1 -w 500 ${ip}`, (error, stdout) => {
            if (error) {
                return resolve(null);
            }
            // El comando 'ping -a' devuelve algo como: "Haciendo ping a NOMBRE_HOST [10.1.1.X] con 32 bytes..."
            const match = stdout.match(/ping a\s+([^\s\[]+)\s+\[/i);
            if (match && match[1] && !match[1].includes(ip)) {
                resolve(match[1]);
            } else {
                resolve(null);
            }
        });
    });
}

// Método 2: Servidor DNS tradicional de Node (Respaldo)
async function getHostnameByDns(ip) {
    try {
        const names = await dns.reverse(ip);
        return names.length > 0 ? names[0] : null;
    } catch {
        return null;
    }
}

// Función principal que barre toda la red en paralelo
async function escanearRedMasivo() {
    if (estaEscaneando) return; 
    estaEscaneando = true;
    
    console.log(`[MONITOREO] Escaneando rango ${RED_BASE}${IP_INICIO} al ${IP_FIN}...`);
    
    let promesasDePing = [];

    for (let i = IP_INICIO; i <= IP_FIN; i++) {
        const ip = `${RED_BASE}${i}`;
        
        let promesa = ping.promise.probe(ip, { timeout: 1.5 })
            .then(async (res) => {
                if (res.alive) {
                    let hostExistente = hostsActivos.find(h => h.ip === ip);
                    
                    if (hostExistente) {
                        hostExistente.status = "online";
                        hostExistente.consecutiveFails = 0;
                        
                        // Si antes no tenía nombre, re-intentamos resolverlo en segundo plano
                        if (hostExistente.name.startsWith("Dispositivo .")) {
                            let nombreReal = await getHostnameViaPingA(ip) || await getHostnameByDns(ip);
                            if (nombreReal) hostExistente.name = nombreReal;
                        }
                    } else {
                        console.log(`[+] Detectado host activo: ${ip}`);
                        
                        // Estrategia doble para sacar el nombre del equipo
                        let nombreReal = await getHostnameViaPingA(ip) || await getHostnameByDns(ip);
                        let nombreFinal = nombreReal ? nombreReal : `Dispositivo .${ip.split('.').pop()}`;
                        
                        hostsActivos.push({
                            name: nombreFinal, 
                            ip: ip,
                            status: "online",
                            consecutiveFails: 0
                        });
                    }
                } else {
                    let hostExistente = hostsActivos.find(h => h.ip === ip);
                    if (hostExistente) {
                        hostExistente.consecutiveFails++;
                        if (hostExistente.consecutiveFails >= 10) {
                            hostExistente.status = "warning";
                        } else {
                            hostExistente.status = "offline";
                        }
                    }
                }
            })
            .catch(() => {});
        
        promesasDePing.push(promesa);
    }

    await Promise.all(promesasDePing);
    
    // Ordenar tarjetas por IP de menor a mayor
    hostsActivos.sort((a, b) => {
        return parseInt(a.ip.split('.').pop()) - parseInt(b.ip.split('.').pop());
    });

    console.log(`[MONITOREO] Escaneo terminado. Dispositivos activos: ${hostsActivos.length}`);
    estaEscaneando = false;
}

// Intervalo de escaneo masivo cada 5 segundos
setInterval(escanearRedMasivo, 5000);
escanearRedMasivo();

app.listen(PORT, () => {
    console.log(`Servidor de monitoreo avanzado corriendo en http://localhost:${PORT}`);
});