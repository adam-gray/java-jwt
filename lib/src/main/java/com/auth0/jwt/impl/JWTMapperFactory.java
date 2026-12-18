package com.auth0.jwt.impl;

import com.auth0.jwt.interfaces.Header;
import com.auth0.jwt.interfaces.Payload;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.module.SimpleModule;
import com.fasterxml.jackson.module.afterburner.AfterburnerModule;

import java.io.ObjectStreamException;
import java.io.Serializable;

/**
 * Internal factory for the Jackson mappers used to create and parse JWTs.
 */
public final class JWTMapperFactory {

    private JWTMapperFactory() {
    }

    /**
     * Creates the default mapper used to parse JWT headers and payloads.
     */
    public static ObjectMapper createParserMapper(boolean afterburnerEnabled) {
        JsonMapper.Builder builder = JsonMapper.builder()
                .disable(SerializationFeature.FAIL_ON_EMPTY_BEANS)
                .serializationInclusion(JsonInclude.Include.NON_EMPTY);
        if (afterburnerEnabled) {
            builder.addModule(new AfterburnerModule());
        }
        ObjectMapper mapper = new ParserMapper(builder.build());
        addParserDeserializers(mapper);
        return mapper;
    }

    /**
     * Creates the default mapper used to serialize JWT headers and payloads.
     */
    public static ObjectMapper createCreatorMapper(boolean afterburnerEnabled) {
        JsonMapper.Builder builder = JsonMapper.builder()
                .configure(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY, true);
        if (afterburnerEnabled) {
            builder.addModule(new AfterburnerModule());
        }
        ObjectMapper mapper = builder.build();
        addCreatorSerializers(mapper);
        return mapper;
    }

    static void addParserDeserializers(ObjectMapper mapper) {
        SimpleModule module = new SimpleModule();
        module.addDeserializer(Payload.class, new PayloadDeserializer());
        module.addDeserializer(Header.class, new HeaderDeserializer());
        mapper.registerModule(module);
    }

    private static void addCreatorSerializers(ObjectMapper mapper) {
        SimpleModule module = new SimpleModule();
        module.addSerializer(PayloadClaimsHolder.class, new PayloadSerializer());
        module.addSerializer(HeaderClaimsHolder.class, new HeaderSerializer());
        mapper.registerModule(module);
    }

    /**
     * The default parser mapper is stored on serializable Header/Payload objects as their
     * {@code ObjectCodec}. Serializing the mapper directly would include internal caches that may
     * contain non-serializable Afterburner-generated classes. Replace it with a marker and restore
     * the static mapper on read.
     */
    private static final class ParserMapper extends JsonMapper {
        private static final long serialVersionUID = 1L;

        private ParserMapper(JsonMapper src) {
            super(src);
        }

        private Object writeReplace() throws ObjectStreamException {
            return new SerializedForm();
        }

        private static final class SerializedForm implements Serializable {
            private static final long serialVersionUID = 1L;

            private Object readResolve() {
                return JWTParser.getDefaultObjectMapper();
            }
        }
    }
}
