import requests
from django.db import transaction


# 1. External HTTP I/O inside Django transaction.atomic (OPS-DB-001)
def checkout_order_unsafe(order, payload):
    with transaction.atomic():
        order.save()
        requests.post('https://hooks.example.com/order', json=payload, timeout=5)


# 2. Unbounded Django ORM .all() query without slicing/pagination (OPS-OOM-001)
def list_all_orders_unsafe():
    return list(Order.objects.all())


# 3. N+1 ORM query inside loop (OPS-PERF-001)
def enrich_orders_unsafe(orders):
    result = []
    for order in orders:
        customer = Customer.objects.get(id=order.customer_id)
        result.append((order, customer))
    return result
