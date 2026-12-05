/**
 * Operational DB anti-patterns for DeepScan evaluation benchmark:
 * 1. External HTTP I/O inside prisma.$transaction (pins DB connection & row locks)
 * 2. Manual BEGIN transaction missing ROLLBACK on error path
 */

export async function checkoutWithWebhook(prisma, orderId, amount) {
  return prisma.$transaction(async (tx) => {
    const order = await tx.order.update({
      where: { id: orderId },
      data: { status: 'pending_payment' },
    });

    // VULNERABILITY: External HTTP call executed inside open DB transaction (OPS-DB-001)
    const response = await fetch('https://payments.example.com/charge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ orderId: order.id, amount }),
      signal: AbortSignal.timeout(5000),
    });

    if (!response.ok) {
      throw new Error('Payment gateway error');
    }

    return tx.order.update({
      where: { id: orderId },
      data: { status: 'paid' },
    });
  });
}

export async function transferFunds(pool, fromId, toId, amount) {
  const client = await pool.connect();
  try {
    // VULNERABILITY: Manual transaction started without ROLLBACK error handling (OPS-DB-002)
    await client.query('BEGIN');
    await client.query('UPDATE accounts SET balance = balance - $1 WHERE id = $2', [
      amount,
      fromId,
    ]);
    await client.query('UPDATE accounts SET balance = balance + $1 WHERE id = $2', [
      amount,
      toId,
    ]);
    await client.query('COMMIT');
    return { ok: true };
  } finally {
    client.release();
  }
}
