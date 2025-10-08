VPN SETTINGS
sudo nano /etc/wireguard/wg0.conf
sudo wg-quick up wg0
sudo wg show

disconnect: sudo wg-quick down wg0
