import requests
from django.db import transaction


# 1. External HTTP call executed AFTER database transaction commits
def checkout_order_safe(order, payload):
    with transaction.atomic():
        order.save()
    requests.post('https://hooks.example.com/order', json=payload, timeout=5)


# 2. Paginated Django ORM query
def list_all_orders_safe():
    return list(Order.objects.all()[:50])


# 3. Eager-loaded relation avoids N+1 queries
def enrich_orders_safe():
    return list(Order.objects.select_related('customer').all()[:50])
