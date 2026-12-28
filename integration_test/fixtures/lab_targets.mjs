// LAB TEST TARGET for the on-device version-check test. It only presents
// banners of real, publicly known software versions so the phone's detection,
// safe scripts and live CVE lookup can be exercised; it runs nothing else.
// Listens on 127.0.0.1 only; the phone reaches it through `adb reverse`.
import net from 'node:net';

const services = {
  2222: {greet: 'SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n'},
  8080: {onData: () => 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><title>Obsidian lab target</title></html>', close: true},
  2121: {greet: '220 (vsFTPd 3.0.3)\r\n', onData: l => l.startsWith('USER') ? '331 Please specify the password.\r\n'
    : l.startsWith('PASS') ? '230 Login successful.\r\n' : l.startsWith('QUIT') ? '221 Goodbye.\r\n' : '500 Unknown command.\r\n'},
  6379: {onData: l => l.startsWith('INFO') ? '$95\r\n# Server\r\nredis_version:6.0.9\r\nredis_mode:standalone\r\nos:Linux 5.4.0-89-generic x86_64\r\n\r\n'
    : l.startsWith('PING') ? '+PONG\r\n' : '-ERR unknown command\r\n'},
};
for (const [port, svc] of Object.entries(services)) {
  net.createServer(sock => {
    sock.on('error', () => {});
    if (svc.greet) sock.write(svc.greet);
    sock.on('data', d => {
      if (!svc.onData) return;
      sock.write(svc.onData(d.toString()));
      if (svc.close) sock.end();
    });
  }).listen(Number(port), '127.0.0.1', () => console.log(`lab target on 127.0.0.1:${port}`));
}
