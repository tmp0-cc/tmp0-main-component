package cc.tmp0.controller;

import cc.tmp0.entity.Snippet;
import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.AnalyticsService;
import cc.tmp0.service.LanguageDetectionService;
import cc.tmp0.service.SnippetService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup;

/** A paste the command line tool encrypted is stored as such, through both forms of the API. */
class SnippetControllerTest {

    /** Base64 of "E2E\x01" and 44 zero bytes, the smallest blob the format can produce. */
    private static final String CIPHERTEXT = "RTJFAQ" + "A".repeat(58);

    private final SnippetRepository repository = mock(SnippetRepository.class);
    private final LanguageDetectionService languages = mock(LanguageDetectionService.class);
    private final RateLimiterService rateLimiter = mock(RateLimiterService.class);
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        when(rateLimiter.isApiSnippetAllowed(any())).thenReturn(true);
        SnippetService service = new SnippetService(repository, mock(BCryptPasswordEncoder.class), mock(AnalyticsService.class));
        mvc = standaloneSetup(new SnippetController(service, rateLimiter, null, null, null, languages, null)).build();
    }

    @Test
    void plainTextKeepsTheEncryptedFlag() throws Exception {
        mvc.perform(post("/api/snippet/create?clientEncrypted=true&autoDetect=true&password=x")
                        .contentType(MediaType.TEXT_PLAIN).content(CIPHERTEXT))
                .andExpect(status().isOk());
        assertStoredEncrypted();
    }

    @Test
    void jsonKeepsTheEncryptedFlag() throws Exception {
        mvc.perform(post("/api/snippet/create").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"content\":\"" + CIPHERTEXT + "\",\"clientEncrypted\":true}"))
                .andExpect(status().isOk());
        assertStoredEncrypted();
    }

    @Test
    void readableTextCannotClaimToBeEncrypted() throws Exception {
        mvc.perform(post("/api/snippet/create?clientEncrypted=true")
                        .contentType(MediaType.TEXT_PLAIN).content("readable"))
                .andExpect(status().isBadRequest());
        verify(repository, never()).save(any());
    }

    private void assertStoredEncrypted() {
        ArgumentCaptor<Snippet> stored = ArgumentCaptor.forClass(Snippet.class);
        verify(repository).save(stored.capture());
        assertThat(stored.getValue().isClientEncrypted()).isTrue();
        assertThat(stored.getValue().isPasswordProtected()).isFalse();
        assertThat(stored.getValue().getLanguage()).isEqualTo("plain");
        verifyNoInteractions(languages);
    }
}
