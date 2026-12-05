# Demo: "Musterfirma GmbH" (fictional)

A deliberately flawed sample project for qready demos. It mirrors typical findings in German
Mittelstand codebases: RSA/JWT login, an old MD5 password hash, a Java service with SHA-1,
a TLS server without hybrid post-quantum key exchange, a weak SSH configuration and a
private key committed to the repository.

All keys here were generated for this demo only and protect nothing. Do not reuse them.

    qready scan examples/demo-mittelstand --policy bsi --out demo-report
