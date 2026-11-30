package com.example.shop;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** Logs a value that comes straight from the customer: the classic Log4Shell setup. */
public class OrderService {

    private static final Logger LOG = LogManager.getLogger(OrderService.class);

    public String placeOrder(String productId, String customerNote) {
        LOG.info("New order for {} with note: {}", productId, customerNote);
        return "order-" + Math.abs(productId.hashCode());
    }
}
