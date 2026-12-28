package com.example.uberprojectauthservice;

import com.example.contracts.RiderProfile;
import com.example.contracts.SaveRiderRequest;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.service.annotation.PutExchange;

public interface EntityClient {

    @PutExchange("/api/v1/riders/{id}")
    RiderProfile saveRider(@PathVariable Long id, @RequestBody SaveRiderRequest request);
}
