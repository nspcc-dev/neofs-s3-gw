package layer

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"slices"

	"github.com/nspcc-dev/neofs-s3-gw/api/data"
	"github.com/nspcc-dev/neofs-s3-gw/api/s3errors"
	"github.com/nspcc-dev/neofs-sdk-go/session/v2"
)

const (
	wildcard = "*"

	attributeCors          = "CORS"
	attributeTags          = "S3_TAGS"
	attributeSettings      = "S3_SETTINGS"
	attributeNotifications = "S3_NOTIFICATIONS"
)

var supportedMethods = map[string]struct{}{"GET": {}, "HEAD": {}, "POST": {}, "PUT": {}, "DELETE": {}}

func (n *layer) storeAttribute(ctx context.Context, bktInfo *data.BucketInfo, attributeName string, payload any, sessionTokenV2 *session.Token) error {
	pl, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	if err = n.neoFS.SetContainerAttribute(ctx, bktInfo.CID, attributeName, string(pl), sessionTokenV2, bktInfo.Revision); err != nil {
		n.cache.DeleteBucket(bktInfo.Name, bktInfo.Namespace)
		return fmt.Errorf("could't store %s %s: %w", bktInfo.CID.EncodeToString(), attributeName, err)
	}

	n.cacheBucketWithAttribute(bktInfo, attributeName, string(pl))

	return nil
}

func (n *layer) PutBucketCORS(ctx context.Context, p *PutCORSParams) error {
	var (
		buf  bytes.Buffer
		tee  = io.TeeReader(p.Reader, &buf)
		cors = &data.CORSConfiguration{}
	)

	if err := xml.NewDecoder(tee).Decode(cors); err != nil {
		return fmt.Errorf("xml decode cors: %w", err)
	}

	if cors.CORSRules == nil {
		return s3errors.GetAPIError(s3errors.ErrMalformedXML)
	}

	if err := checkCORS(cors); err != nil {
		return err
	}

	var sessionTokenV2 *session.Token
	boxData, err := GetBoxData(ctx)
	if err == nil {
		sessionTokenV2 = boxData.Gate.SessionTokenV2
	}

	if err = n.storeAttribute(ctx, p.BktInfo, attributeCors, cors.CORSRules, sessionTokenV2); err != nil {
		return fmt.Errorf("store bucket CORS: %w", err)
	}

	return nil
}

func (n *layer) GetBucketCORS(_ context.Context, bktInfo *data.BucketInfo) (*data.CORSConfiguration, error) {
	if bktInfo.CORS == nil {
		return nil, s3errors.GetAPIError(s3errors.ErrNoSuchCORSConfiguration)
	}

	return bktInfo.CORS, nil
}

func (n *layer) DeleteBucketCORS(ctx context.Context, bktInfo *data.BucketInfo) error {
	var sessionTokenV2 *session.Token
	boxData, err := GetBoxData(ctx)
	if err == nil {
		sessionTokenV2 = boxData.Gate.SessionTokenV2
	}

	if err = n.neoFS.RemoveContainerAttribute(ctx, bktInfo.CID, attributeCors, sessionTokenV2, bktInfo.Revision); err != nil {
		n.cache.DeleteBucket(bktInfo.Name, bktInfo.Namespace)
		return fmt.Errorf("remove bucket CORS: %w", err)
	}

	n.cacheBucketWithAttribute(bktInfo, attributeCors, "")

	return nil
}

func checkCORS(cors *data.CORSConfiguration) error {
	for _, r := range cors.CORSRules {
		for _, m := range r.AllowedMethods {
			if _, ok := supportedMethods[m]; !ok {
				return s3errors.GetAPIErrorWithError(s3errors.ErrCORSUnsupportedMethod, fmt.Errorf("unsupported method is %s", m))
			}
		}
		if slices.Contains(r.ExposeHeaders, wildcard) {
			return s3errors.GetAPIError(s3errors.ErrCORSWildcardExposeHeaders)
		}
	}
	return nil
}
