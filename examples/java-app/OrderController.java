package com.app;

import java.util.List;

public class OrderController {
    private OrderRepository orderRepository;

    public List<Order> listOrders() {
        // Unbounded findAll without Pageable (OPS-OOM-001)
        return orderRepository.findAll();
    }
}
