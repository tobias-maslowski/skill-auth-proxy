export class VaultError extends Error {
  constructor(code, message, status = 502, remediation = 'Check vault item and run: sap doctor') {
    super(message);
    this.code = code;
    this.status = status;
    this.remediation = remediation;
  }
}
