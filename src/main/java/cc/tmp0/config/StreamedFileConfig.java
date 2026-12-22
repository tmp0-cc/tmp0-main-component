package cc.tmp0.config;

import cc.tmp0.util.StreamedFile;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpInputMessage;
import org.springframework.http.HttpOutputMessage;
import org.springframework.http.MediaType;
import org.springframework.http.converter.AbstractHttpMessageConverter;
import org.springframework.http.converter.HttpMessageConverters;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.io.IOException;

/**
 * Teaches Spring MVC to write a {@link StreamedFile}: copy the stream into the response and
 * close it. Nothing else, and that is the point; see {@link StreamedFile} for what Spring does
 * with a resource instead.
 */
@Configuration
public class StreamedFileConfig implements WebMvcConfigurer {

    @Override
    public void configureMessageConverters(HttpMessageConverters.ServerBuilder builder) {
        builder.addCustomConverter(new StreamedFileConverter());
    }

    static final class StreamedFileConverter extends AbstractHttpMessageConverter<StreamedFile> {

        StreamedFileConverter() {
            super(MediaType.ALL);
        }

        @Override
        protected boolean supports(Class<?> type) {
            return StreamedFile.class.isAssignableFrom(type);
        }

        @Override
        public boolean canRead(Class<?> type, MediaType mediaType) {
            return false;
        }

        @Override
        protected StreamedFile readInternal(Class<? extends StreamedFile> type, HttpInputMessage input) {
            throw new HttpMessageNotReadableException("A file is sent, never received, in this form", input);
        }

        @Override
        protected void writeInternal(StreamedFile file, HttpOutputMessage output) throws IOException {
            file.writeTo(output.getBody());
        }
    }
}
