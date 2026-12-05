/**
 * Safe operational DB patterns for DeepScan evaluation benchmark:
 * 1. External HTTP call happens before starting DB transaction
 * 2. Manual BEGIN transaction pairs catch ROLLBACK with finally client.release()
 */

export async function checkoutWithWebhookSafe(prisma, orderId, amount) {
  const response = await fetch('https://payments.example.com/charge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ orderId, amount }),
    signal: AbortSignal.timeout(5000),
  });

  if (!response.ok) {
    throw new Error('Payment gateway error');
  }

  return prisma.$transaction(async (tx) => {
    return tx.order.update({
      where: { id: orderId },
      data: { status: 'paid' },
    });
  });
}

export async function transferFundsSafe(pool, fromId, toId, amount) {
  const client = await pool.connect();
  try {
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
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
