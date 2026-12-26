/**
 * An expected failure caused by input — a bad path, config, report or capture —
 * whose message is all the user needs. Anything else thrown is a bug in ARE, so
 * the CLI offers a stack trace for it (`ARE_DEBUG=1`).
 */
export class UserError extends Error {}
