### Bonus
- Pubkey authentication : SHA256 key generation, Diffie-Hellman algorithm
- Session encryption : Chacha20 after authentication (faster encryption)
- Remote shell : `shell` opens a PTY and execs minishellpp on the host
  - Set `MATT_SHELL` to the minishell binary, or keep `minishellpp` next to the daemon