package cc.tmp0.controller;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Links that arrive with the punctuation of the sentence around them still lead to the file. */
class PageControllerTest {

    @Test
    void findsTheIdUnderThePunctuationAChatProgramAttached() {
        assertThat(PageController.withoutTrailingMarks("AbC123xyz456.")).isEqualTo("AbC123xyz456");
        assertThat(PageController.withoutTrailingMarks("AbC123xyz456)")).isEqualTo("AbC123xyz456");
        assertThat(PageController.withoutTrailingMarks("AbC123xyz456**")).isEqualTo("AbC123xyz456");
        assertThat(PageController.withoutTrailingMarks("AbC123xyz456\".")).isEqualTo("AbC123xyz456");
    }

    @Test
    void doesNotGuessAtLinksThatAreWrongInAnotherWay() {
        assertThat(PageController.withoutTrailingMarks("AbC123xyz456")).isNull();     // nothing to remove
        assertThat(PageController.withoutTrailingMarks("AbC123xyz45")).isNull();      // cut off
        assertThat(PageController.withoutTrailingMarks("AbC123xyz45.")).isNull();
        assertThat(PageController.withoutTrailingMarks("AbC123xyz456x")).isNull();    // which twelve were meant?
        assertThat(PageController.withoutTrailingMarks("AbC123xyz456.x")).isNull();
        assertThat(PageController.withoutTrailingMarks("AbC123xyz456é")).isNull();
        assertThat(PageController.withoutTrailingMarks("AbC-23xyz456.")).isNull();
        assertThat(PageController.withoutTrailingMarks("")).isNull();
        assertThat(PageController.withoutTrailingMarks(null)).isNull();
    }
}
