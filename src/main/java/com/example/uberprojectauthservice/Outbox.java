package com.example.uberprojectauthservice;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Saves events in the caller's transaction and sends them to Kafka afterwards, so an event is sent if and only if
 * the change was saved. An event can be sent twice after a crash, so consumers must accept repeats.
 */
@Component
class Outbox {

    private static final Logger log = LoggerFactory.getLogger(Outbox.class);

    private record Row(long id, String topic, String eventKey, String payload) {
    }

    private final JdbcClient db;
    private final KafkaTemplate<String, String> kafka;
    private final JsonMapper json;
    private final boolean relay;

    Outbox(JdbcClient db, KafkaTemplate<String, String> kafka, JsonMapper json, @Value("${outbox.relay:true}") boolean relay) {
        this.db = db;
        this.kafka = kafka;
        this.json = json;
        this.relay = relay;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void add(String topic, String key, Object event) {
        db.sql("insert into outbox (topic, event_key, payload, created_at) values (?, ?, ?, utc_timestamp(6))")
                .params(topic, key, json.writeValueAsString(event)).update();
    }

    @Scheduled(fixedDelay = 500)
    @Transactional
    public void send() {
        if (!relay) {
            return;
        }
        List<Row> rows = db.sql("select id, topic, event_key, payload from outbox where sent_at is null order by id limit 50 for update skip locked")
                .query(Row.class).list();
        for (Row row : rows) {
            try {
                kafka.send(row.topic(), row.eventKey(), row.payload()).get(10, TimeUnit.SECONDS);
            } catch (Exception ex) {
                log.warn("Kafka did not accept event {}, trying again later: {}", row.id(), ex.toString());
                return; // keeps the order
            }
            db.sql("update outbox set sent_at = utc_timestamp(6) where id = ?").param(row.id()).update();
        }
    }
}
