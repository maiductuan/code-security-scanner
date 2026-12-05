package com.app;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;

public class OrderControllerSafe {
    private OrderRepository orderRepository;

    public Page<Order> listOrders(int page, int size) {
        int safeSize = Math.min(Math.max(1, size), 100);
        return orderRepository.findAll(PageRequest.of(page, safeSize));
    }
}
