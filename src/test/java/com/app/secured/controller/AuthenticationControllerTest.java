package com.app.secured.controller;

import com.app.secured.dto.AuthenticationResponse;
import com.app.secured.dto.RegisterRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AuthenticationControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void sayHello_Success() throws Exception {
        var request = new RegisterRequest("aaa", "bbb", "aaa@aaa.com", "password");
        var result = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType("application/json")
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn();
        var authResponse = objectMapper.readValue(result.getResponse().getContentAsString(), AuthenticationResponse.class);

        mockMvc.perform(get("/api/v1/demo-controller").header("Authorization", "Bearer " + authResponse.token()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").value("Hello from secured endpoint!"));
    }

    @Test
    void sayHello_Forbidden() throws Exception {
        mockMvc.perform(get("/api/v1/demo-controller")).andExpect(status().isForbidden());
    }
}