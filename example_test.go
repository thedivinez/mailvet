package mailvet_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/thedivinez/mailvet"
)

// A sign-up: one Checker for the program, kept fresh in the background. (Not
// run by go test: Start fetches the list from the network.)
func Example() {
	ctx := context.Background() // your program's: Start stops when it ends
	vet := mailvet.New(mailvet.Options{Resolver: net.DefaultResolver, Logger: slog.Default()})
	vet.Start(ctx)

	// At sign-up. Tell the person one thing, whatever the reason; log the reason.
	if err := vet.Check(ctx, "someone@mailinator.com"); err != nil {
		var r *mailvet.Refusal
		if errors.As(err, &r) {
			fmt.Println("refused:", r.Reason) // refused: listed
		}
	}
}

// The two halves apart: the free check before your rate limits, the DNS look
// after them, so that a flood of sign-ups cannot make it ask.
func ExampleChecker_CheckAddress() {
	vet := mailvet.New(mailvet.Options{})
	for _, address := range []string{"ann@company.com", "abuse@company.com", "x@sub.yopmail.com", "not an address"} {
		err := vet.CheckAddress(address)
		switch {
		case errors.Is(err, mailvet.ErrInvalid):
			fmt.Println(address, "→ invalid")
		case err != nil:
			fmt.Println(address, "→", err)
		default:
			fmt.Println(address, "→ ok")
		}
	}
	// Output:
	// ann@company.com → ok
	// abuse@company.com → a role mailbox (abuse@)
	// x@sub.yopmail.com → a listed throwaway domain (sub.yopmail.com)
	// not an address → invalid
}
