### Bonus
- Pubkey authentication : SHA256 key generation, Diffie-Hellman algorithm
- Session encryption : Chacha20 after authentication (faster encryption)
- Session compression : zlib/DEFLATE after authentication (SSH-style delayed compression)
- Later : remote shell (with minishell on the server and a pty ?)