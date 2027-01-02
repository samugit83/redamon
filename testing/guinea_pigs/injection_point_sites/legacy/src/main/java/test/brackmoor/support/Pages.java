package test.brackmoor.support;

import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpMediaTypeException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/** What a visitor sees when a page is missing or could not be made. */
public final class Pages {

    private Pages() {
    }

    @ControllerAdvice
    @Order(1)
    public static class Everywhere {

        @ExceptionHandler({NoResourceFoundException.class, NoHandlerFoundException.class})
        ResponseEntity<String> missing() {
            return Html.page(HttpStatus.NOT_FOUND, "No such page", Html.paragraphs("PartsLedger has no page at this address."));
        }

        @ExceptionHandler({HttpRequestMethodNotSupportedException.class, HttpMediaTypeException.class, ServletRequestBindingException.class})
        ResponseEntity<String> refused() {
            return Html.page(HttpStatus.BAD_REQUEST, "Not possible", Html.paragraphs("This page cannot be called in this way."));
        }
    }

    @ControllerAdvice("test.brackmoor.web")
    @Order(2)
    public static class Stores {

        @ExceptionHandler(Exception.class)
        ResponseEntity<String> failed() {
            return Html.page(HttpStatus.INTERNAL_SERVER_ERROR, "Page not available",
                    Html.paragraphs("PartsLedger could not make this page. Please ring the stores office."));
        }
    }
}
