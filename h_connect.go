package soar

import "context"

// Connect opens the session with the server now, not at the first Dial, and returns once it is up.
// Its handshake is also what tests the resolvers, so with Discovery it is what starts the search.
func (c *Client) Connect(ctx context.Context) error {
	_, err := c.session(ctx)
	return err
}
