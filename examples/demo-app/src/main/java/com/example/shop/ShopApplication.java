package com.example.shop;

public class ShopApplication {

    public static void main(String[] args) {
        String note = args.length > 0 ? args[0] : "please ring twice";
        System.out.println(new ProductNames().displayName("blue coffee mug"));
        System.out.println(new OrderService().placeOrder("mug-42", note));
        System.out.println(new CatalogImporter().importCatalog("name: mug\nprice: 12"));
    }
}
